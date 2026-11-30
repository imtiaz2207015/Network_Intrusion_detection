# SentinelIQ Test Report

**Course:** CSE 3200 — System Development Project (KUET)  
**System:** SentinelIQ AI-Based Network Intrusion Detection System  
**Status:** Draft (Phase A verified results; live multi-attack benchmarks marked `TODO: Phase B`)

---

## 1. Dataset Description
- **Source:** CICIDS2017 (`MachineLearningCVE` CSV files, Canadian Institute for Cybersecurity, University of New Brunswick)
- **Raw combined size (8 CSVs):** `2,830,743` rows × `79` columns
- **Cleaned dataset (`cleaned_dataset.csv`):** `2,827,876` rows (`2,271,320` BENIGN, `556,556` ATTACK)

## 2. Environment Configuration
- **Host machine:** Lenovo IdeaPad Gaming 3, Ubuntu `26.04` (dual boot), `5.1 GiB` RAM (`4.0 GiB` swap), single Wi-Fi interface (`wlo1`)
- **Docker:** `29.10.1` (build `c48360f`)
- **Python environment (`~/nids-venv`):** `scikit-learn 1.9.1`, `scapy 2.8.0`, `pandas 3.1.2`, `numpy 2.5.5`, `joblib 1.6.0`, `pytest 9.2.0`
- **Host IDS:** Suricata `8.0.3` (`69,637` rules; `/etc/suricata/suricata.yaml` interface set from `eth0` to `wlo1`)
- **External scan client:** Phone (Termux, non-root) running `nmap 7.99` on personal phone hotspot network
- **Firewall hardware:** No Raspberry Pi available (`pi_enforcer.py` tested via mocks only)

## 3. Test Methodology
1. **Offline ML Evaluation:** Stratified hold-out split evaluation in `MachineLearningCVE/train_lowmem.py` on the cleaned CICIDS2017 dataset.
2. **Automated Sensor Unit Tests:** `pytest tests -q` inside `MachineLearningCVE/` using `~/nids-venv` (with mocked `iptables` subprocess/HTTP for `pi_enforcer.py` and mocked `log_alert` / synthetic Scapy packets for `live_feature_extractor.py`).
3. **Live Detection Testing:** Non-root `nmap -sT` TCP connect scan from a phone (Termux) targeting the laptop over a personal phone hotspot.
4. **Idle Resource Measurement:** `docker stats --no-stream` and `free -h` captured while the platform and sensor containers were idle.
5. **Remaining Live & Platform Tests:** Marked `TODO: Phase B` until executed by the operator on the isolated hotspot.

---

## A. Model Evaluation (25% Stratified Sample)
Full-dataset training was killed by out-of-memory (OOM) on the `5.1 GB` RAM laptop, so `train_lowmem.py` trained on a **25% stratified sample**:

| Parameter / Metric | Value |
|---|---|
| Algorithm | Random Forest (`scikit-learn 1.9.1`) |
| Feature count | `23` live flow features |
| Hyperparameters | `60` trees, `max_depth=20`, `min_samples_leaf=3`, `n_jobs=2` |
| Training rows (25% sample) | `706,969` |
| Held-out test rows | `141,394` |
| Test accuracy | `~99.68%` |
| ATTACK precision | `0.98` |
| ATTACK recall | `~1.00` (rounded; `30` attacks missed) |
| False alarms (BENIGN flagged as ATTACK) | `424` |

*(Note: Original model `.pkl` files were lost and the deployed model was retrained from the CSVs on this machine.)*

---

## B. Sensor Unit Tests (`MachineLearningCVE/tests`)
- **Command:** `cd MachineLearningCVE && pytest tests -q` (in `~/nids-venv`, `scapy 2.8.0`)
- **Result:** **17 passed, 0 failed** (`5.22 s`)
- **Test files covered:**
  - `tests/test_bruteforce_detection.py` (synthetic Scapy TCP/IP packets, mocked `log_alert`)
  - `tests/test_pi_enforcer.py` (mocked `iptables` subprocess runner and mocked HTTP fetcher/acker)

---

## C. Live Detection Test (Personal Hotspot)
| Test Case | Tool / Setup | Observed Result | Notes |
|---|---|---|---|
| PortScan (TCP connect scan) | Phone Termux `nmap 7.99` (`nmap -sT`, non-root) on personal hotspot | **Detected:** Sensor logged `[ATTACK - PortScan]`; web dashboard showed real `PortScan` alerts | source IPs `192.168.43.21` and `192.168.43.1`, date `2026-12-05`, detected by the ML sensor; `-sS` SYN scan not used (Termux has no root) |
| Suricata signature alerting during `nmap -sT` | Host Suricata `8.0.3` (`69,637` rules, interface `wlo1`) | **0 new `fast.log` alerts** for `nmap -sT` | Suricata ran normally; cause not confirmed |
| Detection delay (seconds) | End-to-end attack-to-dashboard latency | `TODO: Phase B` | — |

---

