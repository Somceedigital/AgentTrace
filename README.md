<div align="center">

# 🛡️ AgentTrace 3.0

<p align="center">
  <img src="assets/agenttrace-dashboard.webp" alt="AgentTrace 3.0 Security Operations Dashboard" width="100%">
</p>

### AI Agent Security Operations Centre

**Detect. Investigate. Manage. Audit.**

An AI-agent security monitoring dashboard that analyses agent-session behaviour, identifies suspicious patterns, prioritises sessions by risk, and supports structured incident investigation.

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Render-46E3B7?logo=render&logoColor=white)](https://agenttrace-y2lq.onrender.com)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/UI-Streamlit-FF4B4B?logo=streamlit&logoColor=white)](https://streamlit.io/)
[![Docker](https://img.shields.io/badge/Container-Docker-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)

**Live application:** https://agenttrace-y2lq.onrender.com  
**Source code:** https://github.com/Somceedigital/AgentTrace

</div>

---

## Table of Contents

- Overview
- Problem
- Solution
- Key Features
- How It Works
- Technology Stack
- Architecture
- Project Structure
- Live Demo
- Run Locally
- Database Configuration
- Evaluation and Limitations
- Roadmap
- Author

## Overview

AI agents can execute sequences of actions, use tools, and interact with digital systems. Their activity needs to be observable so that unusual behaviour can be identified and reviewed.

AgentTrace 3.0 is a prototype AI Agent Security Operations Centre designed to help security analysts examine agent-session behaviour. It combines behavioural feature extraction, machine-learning-based anomaly detection, risk classification, investigation workflows, incident management, and audit history in one dashboard.

The application is deployed on Render and uses Neon PostgreSQL for persistent incident and audit records when `DATABASE_URL` is configured. SQLite is available as a local fallback.

## Problem

As AI agents become more capable and autonomous, unusual execution patterns can be difficult to spot by reviewing activity manually.

Examples include:

- Repeated or excessive actions.
- Unusually high action rates.
- Irregular action timing.
- Potential execution loops.
- Abnormal tool-use patterns.

Without structured monitoring, analysts may struggle to identify suspicious sessions, understand why they were flagged, and document investigation decisions.

## Solution

AgentTrace analyses behavioural indicators from agent-session event data. It uses an Isolation Forest anomaly-detection model to flag sessions that differ from expected behaviour, then applies risk classification and investigation workflows to help analysts prioritise and document their review.

AgentTrace is intended to support human investigation. A flagged session is an indicator for review, not proof that an agent is malicious.

## Key Features

### 1. Behavioural Anomaly Detection

- Extracts behavioural features from agent-session events.
- Uses an Isolation Forest model to identify anomalous sessions.
- Calculates anomaly scores to support review.
- Highlights sessions whose behaviour differs from the observed baseline.

### 2. Risk Classification and Prioritisation

- Classifies sessions by risk severity.
- Uses indicators such as action rate and repeated-action ratio.
- Presents suspicious sessions in a prioritised investigation queue.

### 3. Security Operations Dashboard

- Summarises session counts and anomaly metrics.
- Visualises risk classifications and incident-status distribution.
- Provides filters for risk level, detection result, incident status, and session search.

### 4. Security Investigation Centre

- Allows an analyst to select a session for investigation.
- Presents behavioural evidence and identified threat categories.
- Shows risk classification, anomaly result, and investigation priority.
- Provides supporting feature and recommendation views.

### 5. Incident Management

- Records analyst names and investigation notes.
- Supports incident-status updates, including investigation and resolution.
- Stores incident details and timestamps.

### 6. Audit History and Reports

- Records incident creation and investigation updates.
- Tracks status changes and analyst activity.
- Provides downloadable risk, threat, and incident-register reports.

## How It Works

1. **Session data:** AgentTrace reads the available agent-session event dataset.
2. **Feature extraction:** Behavioural indicators are calculated from session events.
3. **Anomaly detection:** The Isolation Forest model identifies sessions that differ from the learned behavioural pattern.
4. **Risk classification:** Suspicious sessions are assigned risk levels and investigation priorities.
5. **Investigation:** An analyst reviews the session evidence and records findings.
6. **Incident management:** The analyst updates the incident status and records a resolution summary when appropriate.
7. **Audit trail:** Investigation actions and status changes are recorded for later review.

## Technology Stack

| Technology | Role |
|---|---|
| Python | Core application and data processing |
| Pandas | Data manipulation and behavioural analysis |
| NumPy | Numerical operations |
| Scikit-learn | Machine-learning anomaly detection |
| Isolation Forest | Unsupervised anomaly-detection algorithm |
| Streamlit | Interactive security dashboard |
| Plotly | Data visualisation |
| PostgreSQL (Neon) | Persistent incident and audit storage |
| SQLite | Local database fallback |
| Docker | Application containerisation |
| Render | Hosted application deployment |

## Architecture

```text
Agent-session event data
          |
          v
Behavioural feature extraction
          |
          v
Isolation Forest anomaly detection
          |
          v
Risk classification and prioritisation
          |
          v
Streamlit Security Operations Dashboard
          |
          +-------------------------------+
          |                               |
          v                               v
Security investigation              Incident management
          |                               |
          +---------------+---------------+
                          |
                          v
                   Audit history
                          |
                          v
             Neon PostgreSQL / SQLite
```

## Project Structure

The repository is organised into the following main areas:

```text
AgentTrace/
├── .streamlit/
├── dashboard/
│   └── app.py
├── data/
│   ├── raw/
│   ├── processed/
│   └── evaluation/
├── evaluation/
│   ├── evaluate_holdout.py
│   └── inspect_false_positives.py
├── src/
│   ├── features/
│   │   ├── extract.py
│   │   └── generate_synthetic_data.py
│   ├── models/
│   │   ├── train.py
│   │   ├── predict.py
│   │   ├── risk_classifier.py
│   │   ├── explain.py
│   │   └── threat_investigator.py
│   └── main.py
├── tests/
├── README.md
├── requirements.txt
└── .gitignore
```

This is a simplified view of the repository. Additional deployment and configuration files may be present.

## Live Demo

**Open AgentTrace:** https://agenttrace-y2lq.onrender.com

The deployed demonstration includes:

1. Security posture overview.
2. Threat intelligence visualisations.
3. Prioritised investigation queue.
4. Behavioural evidence and threat categories.
5. Incident management workspace.
6. Incident audit history.
7. Security and incident report exports.

> **Hosting note:** The application is hosted on Render's free instance. The service may spin down after inactivity, so the first request after a period of inactivity can take longer to load.

## Run Locally

### Prerequisites

- Python 3.10 or later.
- Git.
- A terminal or PowerShell.
- The project dependencies listed in `requirements.txt`.

### 1. Clone the repository

```bash
git clone https://github.com/Somceedigital/AgentTrace.git
cd AgentTrace
```

### 2. Create a virtual environment

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Configure the database

For local use, the application can use its SQLite fallback. To use PostgreSQL, configure the `DATABASE_URL` environment variable with your own PostgreSQL connection string.

**PowerShell (current terminal session):**

```powershell
$env:DATABASE_URL = "postgresql://USERNAME:PASSWORD@HOST/DATABASE?sslmode=require"
```

Do not commit real credentials or `.env` files to GitHub.

### 5. Start the dashboard

```bash
streamlit run dashboard/app.py
```

Open the local URL printed in the terminal by Streamlit.

## Database Configuration

AgentTrace supports two database modes:

- **PostgreSQL:** When `DATABASE_URL` is configured, the application uses PostgreSQL. The deployed instance is configured to use Neon PostgreSQL for incident and audit persistence.
- **SQLite fallback:** When `DATABASE_URL` is not configured, the application uses SQLite for local operation.

For hosted deployment, set `DATABASE_URL` in the hosting provider's environment-variable settings. Keep the connection string private and never place it in source code, screenshots, or public documentation.

## Evaluation and Limitations

The repository's initial holdout evaluation, using a small synthetic behavioural dataset, reported:

| Metric | Result |
|---|---:|
| Accuracy | 72.22% |
| Suspicious holdout samples | 4 |
| Suspicious false negatives in this holdout | 0 |

These are initial prototype results from a small synthetic evaluation set. They should not be interpreted as production-level detection performance or as evidence of generalisation to real-world agent traffic.

Current limitations:

- Initial evaluation uses synthetic behavioural data.
- The holdout dataset is small.
- Detection performance needs validation against larger and more realistic agent-execution datasets.
- Risk classifications support analyst review and do not replace human security judgement.
- The current prototype is not a validated production security platform.

## Roadmap

Potential next development steps include:

- Integrating live agent execution logs and additional agent frameworks.
- Evaluating detection performance on larger, realistic datasets.
- Improving anomaly explanations and investigation recommendations.
- Expanding alerting and monitoring capabilities.
- Adding further model evaluation, testing, and security controls.

## Author

**Somceedigital**

- GitHub: https://github.com/Somceedigital
- Project: https://github.com/Somceedigital/AgentTrace
- Live application: https://agenttrace-y2lq.onrender.com

---

<div align="center">

**AgentTrace 3.0 — Making AI agent behaviour easier to detect, investigate, and audit.**

Built as a hackathon project.

</div>