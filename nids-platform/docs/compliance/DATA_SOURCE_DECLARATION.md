# Data Source & Rule Source Declaration — SentinelIQ NIDS

**Project:** SentinelIQ Network Intrusion Detection System (NIDS)  
**Course Deliverable:** KUET CSE 3200  
**Document Purpose:** Declare all external datasets and signature rulesets used for model training, evaluation, and runtime threat detection.

---

## 1. Machine Learning Dataset: CICIDS2017

| Field | Details |
| :--- | :--- |
| **Dataset Name** | Intrusion Detection Evaluation Dataset (CICIDS2017) |
| **Creator / Publisher** | Canadian Institute for Cybersecurity (CIC), University of New Brunswick (UNB), Fredericton, NB, Canada |
| **Official Source URL** | https://www.unb.ca/cic/datasets/ids-2017.html |
| **Access / Download Date** | `[DD-Mon-2026]` |
| **Data Format Used** | Generated labeled network flow CSV files (`MachineLearningCVE` subset, CICFlowMeter features) |
| **License / Terms of Use** | UNB CIC Academic & Research Dataset Terms — freely available for research, academic, educational, and redistribution purposes, subject to mandatory attribution and citation of the original publication. |

### How CICIDS2017 Was Used in SentinelIQ
1. **Model Training:** The labeled network flow records from CICIDS2017 (covering benign traffic and major attack categories including DoS/DDoS, PortScan, Brute Force, Botnet, Infiltration, and Web Attacks) were preprocessed and used to train SentinelIQ's supervised and unsupervised models (`selected_features_model.pkl`, `multiclass_model.pkl`, `random_forest_model.pkl`, and `isolation_forest_model.pkl`).
2. **Feature Engineering & Selection:** Flow-level statistical features extracted by CICFlowMeter were analyzed to select a compact feature subset reproducible in real time by the Scapy-based live sensor (`live_feature_extractor.py`).
3. **Model Evaluation & Explainability:** Held-out test splits from CICIDS2017 were used to compute precision, recall, F1-score, ROC-AUC, and confusion matrices (displayed in the Model Performance dashboard via `frontend/src/modelMetrics.json`), and to initialize TreeSHAP explainability (`alert-service/shap_explainer.py`).
4. **No Raw Dataset Bundling:** The raw CICIDS2017 CSV/PCAP files are **not** bundled into the deployed SentinelIQ web application containers (`auth-service`, `alert-service`, `analytics-service`, `frontend`). Only the trained model weights (`.pkl`) are mounted/loaded for inference.

### Mandatory Citation
Per the Canadian Institute for Cybersecurity dataset policy, any report or publication referencing CICIDS2017 must cite:

> Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani, *"Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,"* Proceedings of the 4th International Conference on Information Systems Security and Privacy (ICISSP), Portugal, January 2018.

---

## 2. Signature Rule Source: Suricata Emerging Threats (ET) Open Ruleset

| Field | Details |
| :--- | :--- |
| **Ruleset Name** | Emerging Threats (ET) Open Ruleset for Suricata |
| **Maintainer / Publisher** | Proofpoint, Inc. (Emerging Threats community project) |
| **Official Source URL** | https://rules.emergingthreats.net/open/ |
| **Access / Update Date** | `[DD-Mon-2026]` |
| **Distribution Mechanism** | Managed on the host sensor via `suricata-update` |
| **License / Terms of Use** | Open-source / BSD-style permissive ruleset (Proofpoint ET Open community tier; distinct from the commercial ET Pro subscription) |

### How ET Open Rules Are Used in SentinelIQ
1. **Runtime Signature Detection:** The host-installed Suricata IDS engine loads the ET Open ruleset to inspect live network traffic for known attack signatures (e.g., scans, exploits, malware C2, policy violations).
2. **Decoupled Alert Ingestion:** Suricata writes structured JSON events to `/var/log/suricata/eve.json`. SentinelIQ's sensor container mounts `/var/log/suricata` read-only (`docker-compose.sensor.yml`) and forwards parsed alerts via `suricata_forwarder.py` to `alert-service` for correlation with ML alerts.
3. **No Ruleset Modification or Redistribution:** SentinelIQ does not redistribute modified copies of the ET Open ruleset in its repository; operators fetch the ruleset directly from the official upstream feed on the sensor host.

---

## 3. Verification Notes
- Both upstream sources were verified against their official institutional/project pages:
  - CICIDS2017: `https://www.unb.ca/cic/datasets/ids-2017.html`
  - Proofpoint Emerging Threats Open: `https://rules.emergingthreats.net/open/`
- Remember to replace `[DD-Mon-2026]` with the exact dates your team downloaded CICIDS2017 and last ran `suricata-update` before final submission.
