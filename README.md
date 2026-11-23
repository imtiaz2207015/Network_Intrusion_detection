# SentinelIQ — AI-Based Network Intrusion Detection System

KUET CSE 3200 System Development Project: a real-time, defensive Network Intrusion Detection System combining a Scapy + Random Forest live packet sensor, host-based Suricata signatures, and a Docker Compose web platform.

## Architecture
- **Live Sensor (`MachineLearningCVE/`):** Scapy packet capture (`live_feature_extractor.py`), 23-feature Random Forest classifier (`selected_features_model.pkl`), rule-based detectors (PortScan, DoS/SYN Flood, BruteForce, ICMP Flood, UDP Flood — implemented; live-verified so far: PortScan only), and Suricata `eve.json` forwarder (`suricata_forwarder.py`).
- **Platform Server (`nids-platform/`):**
  - `gateway` (`nginx:alpine`): reverse proxy and UI entry point on port `8088`
  - `frontend` (React + Vite): dashboard, alerts, analytics, model benchmark, AI assistant, settings
  - `auth` (`auth-service`, Flask): registration, OTP/password reset, JWT authentication
  - `alert` (`alert-service`, Flask): alert ingestion, TreeSHAP explainability, AI triage/chat, IP blocklist
  - `analytics` (`analytics-service`, Flask): statistics and PDF report generation
  - `db` (`postgres:16-alpine`): PostgreSQL (`auth_db`, `alerts_db`), bound locally to `127.0.0.1:5433`

## Dataset
Download CICIDS2017 (MachineLearningCVE CSVs) from https://www.unb.ca/cic/datasets/ids-2017.html and place them in a MachineLearningCVE/ folder.
- Raw combined dataset (8 CSVs): `2,830,743` rows × `79` columns.
- After cleaning (`cleaned_dataset.csv`): `2,827,876` rows (`2,271,320` BENIGN, `556,556` ATTACK).

## Rebuilding the ML Model
Trained `.pkl` files are gitignored and **not stored in Git**. To rebuild `MachineLearningCVE/selected_features_model.pkl` from the CICIDS2017 CSVs:
1. Combine the 8 CICIDS2017 `MachineLearningCVE` CSV files.
2. Run preprocessing: `python preprocess.py` (produces `cleaned_dataset.csv`).
3. Train the low-memory model: `python train_lowmem.py` (saves `selected_features_model.pkl`).

> **Memory note:** Full-dataset training was killed by out-of-memory (OOM) on a 5.1 GB RAM laptop, so `train_lowmem.py` uses a **25% stratified training sample** (`706,969` train rows, `141,394` test rows, `60` trees, `max_depth=20`, `min_samples_leaf=3`, `n_jobs=2`, `scikit-learn 1.9.1`).
> - Held-out CICIDS2017 test results: accuracy `~99.68%`, ATTACK precision `0.98`, recall `~1.00 (rounded; 30 attacks missed)`, `424` false alarms.

## Running the Platform Server
1. Create `nids-platform/.env` (gitignored; never commit real keys or passwords). Variable names in `docker-compose.yml`:
   - Required: `POSTGRES_USER`, `POSTGRES_PASSWORD`, `JWT_SECRET` (generate with `python -c "import secrets; print(secrets.token_hex(32))"`), `SENSOR_KEY`
   - Optional / feature-specific: `GOOGLE_CLIENT_ID`, `SMTP_USER`, `SMTP_APP_PASSWORD`, `FRONTEND_URL`, `ANTHROPIC_API_KEY`, `GROQ_API_KEY`, `LEGACY_OWNER_EMAIL`, `MODEL_PATH`, `SENSOR_TZ`
2. Start the server inside `nids-platform/`:
   ```bash
   cd nids-platform
   docker compose up -d
   ```
   *(Use `docker compose up -d --build` after code changes. Do **not** run `docker compose down -v` if you want to keep database data.)*
3. Open `http://localhost:8088` in your browser.

## Running the Live Sensor
The sensor runs via `nids-platform/docker-compose.sensor.yml` (`network_mode: host`, capabilities `NET_RAW` and `NET_ADMIN`) or in `~/nids-venv`.

Provide these environment variables (use placeholders, never commit real keys):
- `SERVER_URL=http://<SERVER_HOST>:8088`
- `SENSOR_KEY=<YOUR_SENSOR_KEY>`
- `SNIFF_IFACE=<YOUR_INTERFACE>` (for example `wlo1` on a Wi-Fi laptop; check with `ip link`)
- Optional: `TRUSTED_IPS`, `ML_MIN_CONF` (default `0.80`), `HEARTBEAT_INTERVAL` (default `30`)

Start the sensor container from `nids-platform/`:
```bash
docker compose -f docker-compose.sensor.yml --env-file <path-to-sensor-env> up -d
```

## Suricata Configuration Note
- Suricata (`8.0.3`, `69,637` rules) runs on the host and writes JSON logs to `/var/log/suricata/eve.json`, mounted read-only into the sensor container.
- **Interface match required:** In `/etc/suricata/suricata.yaml`, set the capture interface to match your machine's active interface (e.g., `wlo1` instead of the default `eth0`).
- Observed limitation: in local hotspot testing, Suricata ran without errors but produced no new `fast.log` alerts for `nmap -sT` TCP connect scans.

## Raspberry Pi Notes (Unverified on Hardware)
- **Unverified on hardware:** No Raspberry Pi was available during evaluation, so `MachineLearningCVE/pi_enforcer.py` (`iptables`, `DRY_RUN=1` default) was verified only with mocked unit tests, not on real `iptables` or Pi hardware.
- `MachineLearningCVE/suricata_forwarder.py` is designed to forward `/var/log/suricata/eve.json` events to `/api/ingest/alerts` using `SENSOR_KEY` (unverified on Pi hardware).

## Verification Summary
- **Sensor unit tests:** `cd MachineLearningCVE && pytest tests -q` → `17 passed, 0 failed` (`5.22 s`, `scapy 2.8.0` in `~/nids-venv`).
- **Live hotspot test:** Detected real `PortScan` alerts (`[ATTACK - PortScan]`) from a phone running Termux `nmap 7.99` (`nmap -sT`, no root) on a personal hotspot.

## Ethics & Authorized Use
SentinelIQ is strictly a **defensive** monitoring and academic project. Only capture traffic and run detection tests on networks and devices you own or have explicit authorization to test (such as an isolated personal hotspot). Never run scans or flood tests against external or campus networks.

