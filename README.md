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

