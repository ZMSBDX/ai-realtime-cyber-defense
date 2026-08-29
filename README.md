# AI-Based Real-Time Multi-Attack Detection & Autonomous Defense System

Senior (graduation) thesis project — B.Sc. Computer Engineering, Erciyes University.

**Team:** Muhammed Said Berke Darığa, Ahmet Dilek
**Advisor:** Prof. Dr. Bahriye Akay

## Overview

Traditional signature-based IDS/IPS tools struggle against unseen ("zero-day") attack patterns. This project builds a machine-learning-based intrusion detection and autonomous response system that goes beyond an academic classifier: it runs on **live network traffic** in a real virtual network, classifies attacks in real time, and automatically blocks malicious source IPs.

## Architecture

![System architecture](assets/architecture-diagram.png)

Incoming traffic is preprocessed into flow-level features, scored by the trained model for anomalies, and — when an attack is detected — classified by type (DoS, DDoS, brute force, web attacks, botnet, etc.) before an autonomous response (logging, alerting, automatic IP blocking) is triggered. The model is continuously retrained on the evolving "normal" traffic profile.

## Methodology

- **Dataset:** [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html) (Canadian Institute for Cybersecurity) — several million labeled network flow records covering benign traffic and 14 attack types.
- **Feature engineering:** high dimensionality and severe class imbalance were addressed with **EAFS** (Ensemble Automatic Feature Selection), **NSOM** scoring, and **SMOTE** oversampling for underrepresented attack classes.
- **Models compared:** Random Forest and XGBoost.
- **Feature-count ablation:** the pipeline was evaluated with 13, 18, and 24 selected features to measure the accuracy/complexity trade-off.

![Accuracy by feature count and attack type](assets/feature-comparison-results.png)

All three configurations perform almost identically (98.18% / 98.23% / 98.21% overall accuracy), so the **13-feature model** was selected as the final, deployed configuration for its lower complexity and faster real-time inference, with no meaningful accuracy cost.

## Results

![Confusion matrix](assets/confusion-matrix.png)

The final model reaches ~98% overall accuracy, with strong detection of DDoS, DoS, brute-force and botnet traffic. The main remaining confusion is between **Benign/Infiltration** traffic, a known hard case in the CSE-CIC-IDS2018 dataset because infiltration flows closely resemble normal behavior.

## Live testbed

Beyond offline training, the model was deployed and tested on a live virtual network:

- **Ubuntu Server** — the victim / defender machine, running the trained model
- **Kali Linux** — the attacker machine, used to generate real attack traffic
- **tcpdump + CICFlowMeter** — live packet capture and flow-feature extraction
- **Real-time loop** ([`src/realtime_ids.py`](src/realtime_ids.py)) — captures a rolling window of traffic, extracts features, classifies it with the trained model, logs the result, and automatically blocks attacking IPs via `iptables` when an attack is detected

## Repository contents

```
notebooks/
  01_feature_selection_eafs.ipynb   # EAFS + NSOM feature selection
  02_data_preprocessing.ipynb       # Raw CSE-CIC-IDS2018 cleaning / preprocessing
  03_model_training.ipynb           # Final model training (Random Forest / XGBoost, SMOTE)
src/
  realtime_ids.py                   # Live capture -> inference -> autonomous IP blocking
assets/                             # Diagrams and result figures used in this README
```

**Note on data and model weights:** the raw CSE-CIC-IDS2018 dataset (tens of GB) and the trained model binaries are not included in this repository due to size. The dataset is publicly available at the link above; the notebooks reproduce the full pipeline from raw data to trained model.

## Acknowledgements

Developed as part of the Erciyes University Software Technologies Club (ERÜ YZ-BGK) under the guidance of Prof. Dr. Bahriye Akay.
