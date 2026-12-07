# Authors & Code Ownership Declaration

**Project:** SentinelIQ — Real-Time AI-Assisted Network Intrusion Detection and Prevention Platform  
**Course:** CSE 3200: System Development Project  
**Department:** Department of Computer Science and Engineering, Khulna University of Engineering & Technology (KUET)  
**Supervisor:** Subah Nawar, Lecturer, Dept. of CSE, KUET  

---

## Group Members & Contribution Summary

| Name | Roll No. | Primary Contributions |
| :--- | :--- | :--- |
| **Tahani Imtiaz** | 2207015 | System architecture, Docker Compose stack & Nginx gateway, Flask microservices (uth-service, lert-service, nalytics-service), PostgreSQL schema & multi-tenant RBAC isolation, TreeSHAP integration, live Scapy sensor & Suricata forwarder, Raspberry Pi iptables enforcer (pi_enforcer.py), automated pytest suites, and compliance documentation. |
| **Sanzida Alam Jerin** | 2207010 | CICIDS2017 dataset preprocessing & feature selection, Random Forest (78-feature, 23-feature live, 11-class) and Isolation Forest model training/evaluation, React/Vite frontend dashboard UI (Dashboard, Alerts, Blocked IPs, Analytics, AI Assistant, Security Chat, Settings), responsive dark/light theme styling, lab attack testing, and report documentation. |

---

## Third-Party Libraries & Tools Used

All third-party libraries and tools were verified against installed package metadata and official project pages. See 
ids-platform/docs/compliance/THIRD_PARTY_LICENSES.md and 
ids-platform/docs/compliance/licenses_full.csv for the complete 209-entry inventory (including transitive dependencies and copyleft notes).

- **Backend (Python):** Flask (BSD-3-Clause), PyJWT (MIT), gunicorn (MIT), psycopg2-binary (LGPL with exceptions), google-auth (Apache-2.0), requests (Apache-2.0), reportlab (BSD), tzdata (Apache-2.0), pytest (MIT).
- **ML & Sensor:** scikit-learn (BSD-3-Clause), shap (MIT), joblib (BSD-3-Clause), NumPy (BSD-3-Clause), pandas (BSD-3-Clause), Scapy (GPL-2.0-only), libpcap0.8 (BSD-3-Clause).
- **Frontend (Node & CDN):** React / React DOM / React Router (MIT), Vite & ESLint (MIT), @fontsource/poppins (OFL-1.1), JetBrains Mono (OFL-1.1), swagger-ui-dist (Apache-2.0).
- **Infrastructure & Security Tools:** Docker Engine (Apache-2.0) / Docker Desktop (Docker Subscription Service Agreement, education tier), PostgreSQL (PostgreSQL License), Nginx (BSD-2-Clause), Suricata (GPL-2.0-only), iptables (GPL-2.0-only), hping3 (GPL-2.0-only), nmap (NPSL-0.95).

---

## External Datasets & Rule Sources

- **CICIDS2017 Dataset:** Canadian Institute for Cybersecurity (CIC), University of New Brunswick — https://www.unb.ca/cic/datasets/ids-2017.html (Sharafaldin, Lashkari & Ghorbani, ICISSP 2018).
- **Emerging Threats (ET) Open Ruleset:** Proofpoint / Emerging Threats — https://rules.emergingthreats.net/open/ (BSD-style open-source ruleset for Suricata).
- **External Code Sources:** None copied from external project templates or third-party repositories; all application modules were written specifically for this course project.
