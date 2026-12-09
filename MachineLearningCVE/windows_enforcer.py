#!/usr/bin/env python3
"""
SentinelIQ Windows Laptop Host Firewall Enforcer (Windows Defender Firewall / netsh).

Runs natively on the Windows laptop HOST (requires Administrator privileges when DRY_RUN=0).
Polls GET {PLATFORM_URL}/api/alerts/sensor/blocked-ips with X-Sensor-Key,
applies pending block/unblock commands in strict creation order, ACKs them,
and reconciles Windows Defender Firewall rules named:
  - SentinelIQ_Block_<IP>_IN   (inbound block)
  - SentinelIQ_Block_<IP>_OUT  (outbound block)

Safety guarantees:
  - Never blocks loopback (127.0.0.1), unspecified (0.0.0.0), local host IPs,
    auto-detected default router/gateway IPs, PROTECTED_IPS, or platform allowlist.
  - Strict IPv4 validation before passing any argument to netsh (no shell=True).
  - DRY_RUN=1 by default; set DRY_RUN=0 to apply live Windows Firewall rules.
"""

import argparse
import logging
import os
import re
import subprocess
import sys

from pi_enforcer import (
    PiEnforcer,
    _env_dry_run,
    _env_poll_interval,
    build_protected_ips,
    get_local_ips,
    validate_ipv4,
)

log = logging.getLogger("windows_enforcer")

NETSH_BIN = "netsh"
RULE_PREFIX = "SentinelIQ_Block_"
_RULE_NAME_RE = re.compile(
    r"^Rule Name:\s*" + re.escape(RULE_PREFIX) + r"([0-9.]+)(?:_(?:IN|OUT))?\s*$",
    re.IGNORECASE,
)
_GATEWAY_RE = re.compile(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+")


def get_windows_gateway_ips(runner=None):
    """Auto-detect IPv4 default gateway(s) on Windows so the router is never blocked."""
    run_fn = runner or subprocess.run
    gateways = set()
    try:
        res = run_fn(
            ["route", "print", "0.0.0.0"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0 and res.stdout:
            for line in res.stdout.splitlines():
                m = _GATEWAY_RE.match(line)
                if m:
                    ip = validate_ipv4(m.group(1))
                    if ip and ip != "0.0.0.0":
                        gateways.add(ip)
    except Exception as e:
        log.debug("Could not auto-detect Windows gateway IP: %s", e)
    return gateways


def build_windows_protected_ips(extra_protected=None, local_ips=None, gateway_ips=None):
    """Build protected IP set including loopback, local host IPs, Windows gateways, and PROTECTED_IPS."""
    gws = get_windows_gateway_ips() if gateway_ips is None else set(gateway_ips)
    extra = set(gws)
    if extra_protected:
        extra |= set(extra_protected)
    return build_protected_ips(extra_protected=extra, local_ips=local_ips)


def rule_names_for_ip(ip):
    """Return (inbound_rule_name, outbound_rule_name) for a validated IPv4 string."""
    valid = validate_ipv4(ip)
    if not valid:
        raise ValueError(f"Invalid IPv4 address: {ip!r}")
    return f"{RULE_PREFIX}{valid}_IN", f"{RULE_PREFIX}{valid}_OUT"


class WindowsFirewallBackend:
    """Safe wrapper around Windows Defender Firewall (`netsh advfirewall firewall`)."""

    def __init__(self, dry_run=True, runner=None):
        self.dry_run = bool(dry_run)
        self._runner = runner or subprocess.run
        self._dry_state = set()

    def _run(self, args, *, mutating=False):
        cmd = [NETSH_BIN, "advfirewall", "firewall"] + list(args)
        if mutating and self.dry_run:
            log.info("[DRY_RUN] would run: %s", " ".join(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return self._runner(
            cmd,
            capture_output=True,
            text=True,
            check=False,
        )

    def ensure_chain_and_jump(self):
        """No-op for Windows Firewall (rules live in standard Windows Firewall profiles)."""
        return

    def current_blocked_ips(self):
        if self.dry_run:
            return set(self._dry_state)
        res = self._run(["show", "rule", "name=all", "dir=in"], mutating=False)
        if res.returncode != 0:
            return set()
        ips = set()
        for line in (res.stdout or "").splitlines():
            m = _RULE_NAME_RE.match(line.strip())
            if not m:
                continue
            ip = validate_ipv4(m.group(1))
            if ip:
                ips.add(ip)
        return ips

    def add_ip(self, ip):
        in_name, out_name = rule_names_for_ip(ip)
        valid = validate_ipv4(ip)
        for name, direction in ((in_name, "in"), (out_name, "out")):
            res = self._run(
                [
                    "add",
                    "rule",
                    f"name={name}",
                    f"dir={direction}",
                    "action=block",
                    f"remoteip={valid}",
                    "enable=yes",
                ],
                mutating=True,
            )
            if res.returncode != 0:
                err = (res.stderr or res.stdout or "").strip()
                raise RuntimeError(f"Failed to add Windows Firewall rule {name}: {err}")
        if self.dry_run:
            self._dry_state.add(valid)
        else:
            log.info("Blocked IP %s in Windows Defender Firewall (%s / %s)", valid, in_name, out_name)

    def remove_ip(self, ip):
        in_name, out_name = rule_names_for_ip(ip)
        valid = validate_ipv4(ip)
        for name in (in_name, out_name):
            res = self._run(["delete", "rule", f"name={name}"], mutating=True)
            # netsh returns non-zero if rule already absent; treat "No rules match" as idempotent
            if res.returncode != 0:
                combined = ((res.stderr or "") + " " + (res.stdout or "")).lower()
                if "no rules match" not in combined:
                    raise RuntimeError(
                        f"Failed to remove Windows Firewall rule {name}: {combined.strip()}"
                    )
        if self.dry_run:
            self._dry_state.discard(valid)
        else:
            log.info("Removed Windows Defender Firewall block for IP %s", valid)

    def status_text(self):
        ips = sorted(self.current_blocked_ips())
        lines = [f"SentinelIQ Windows Firewall blocks ({len(ips)} active):"]
        if not ips:
            lines.append("  (none)")
        else:
            for ip in ips:
                lines.append(f"  - {ip}  ({RULE_PREFIX}{ip}_IN / _OUT)")
        return "\n".join(lines)

    def cleanup(self):
        if self.dry_run:
            for ip in sorted(self._dry_state):
                self.remove_ip(ip)
            self._dry_state.clear()
            log.info("[DRY_RUN] Cleaned up all SentinelIQ Windows Firewall rules")
            return

        ips = sorted(self.current_blocked_ips())
        if not ips:
            log.info("No SentinelIQ Windows Firewall rules found; nothing to clean up")
            return
        for ip in ips:
            self.remove_ip(ip)
        log.info("Removed %d SentinelIQ Windows Firewall block(s)", len(ips))


def create_windows_enforcer(
    platform_url=None,
    sensor_key=None,
    *,
    poll_interval=None,
    dry_run=None,
    protected_ips=None,
    local_ips=None,
    gateway_ips=None,
    backend=None,
    fetcher=None,
    acker=None,
):
    """Factory that returns a PiEnforcer configured with WindowsFirewallBackend & Windows safeguards."""
    eff_dry = _env_dry_run() if dry_run is None else bool(dry_run)
    eff_protected = build_windows_protected_ips(
        extra_protected=protected_ips,
        local_ips=local_ips,
        gateway_ips=gateway_ips,
    )
    wf_backend = backend or WindowsFirewallBackend(dry_run=eff_dry)
    return PiEnforcer(
        platform_url=platform_url,
        sensor_key=sensor_key,
        poll_interval=poll_interval,
        dry_run=eff_dry,
        protected_ips=eff_protected,
        local_ips=local_ips if local_ips is not None else get_local_ips(),
        backend=wf_backend,
        fetcher=fetcher,
        acker=acker,
    )


def build_arg_parser():
    p = argparse.ArgumentParser(
        description="SentinelIQ Windows Laptop Host Firewall Enforcer (Windows Defender Firewall)"
    )
    group = p.add_mutually_exclusive_group()
    group.add_argument("--status", action="store_true", help="Print active SentinelIQ firewall rules and exit")
    group.add_argument("--cleanup", action="store_true", help="Remove all SentinelIQ_Block_* firewall rules and exit")
    group.add_argument("--once", action="store_true", help="Run one poll/reconcile cycle and exit")
    return p


def main(argv=None):
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    args = build_arg_parser().parse_args(argv)
    dry_run = _env_dry_run()

    if args.status:
        backend = WindowsFirewallBackend(dry_run=False)
        print(backend.status_text())
        return 0

    if args.cleanup:
        backend = WindowsFirewallBackend(dry_run=dry_run)
        backend.cleanup()
        return 0

    enforcer = create_windows_enforcer(dry_run=dry_run)
    if args.once:
        res = enforcer.sync_once()
        return 0 if res["ok"] else 1

    log.info(
        "Starting Windows Firewall enforcer (poll=%.1fs, dry_run=%s, protected=%d)",
        enforcer.poll_interval,
        enforcer.dry_run,
        len(enforcer.protected_ips),
    )
    enforcer.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
