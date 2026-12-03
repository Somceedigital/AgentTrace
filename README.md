\<div align="center">

# 🛡️ AgentTrace 3.0

### AI Agent Security Operations Centre

**Detect. Investigate. Manage. Audit.**

An AI-agent security monitoring platform that analyses agent-session behaviour, identifies anomalous activity, prioritises sessions by risk, and supports structured security investigations.

\<p align="center">   \<img src="assets/agenttrace-dashboard.webp" alt="AgentTrace 3.0 Security Operations Dashboard" width="100%"> \</p>



\


[**Launch Live Demo**](https://agenttrace-y2lq.onrender.com) · [**View Source Code**](https://github.com/Somceedigital/AgentTrace)

\</div>

---

## 📌 Table of Contents

- [Overview](#-overview)
- [The Problem](#-the-problem)
- [The Solution](#-the-solution)
- [Key Capabilities](#-key-capabilities)
- [How It Works](#-how-it-works)
- [System Architecture](#️-system-architecture)
- [Technology Stack](#️-technology-stack)
- [Repository Structure](#-repository-structure)
- [Live Demonstration](#-live-demonstration)
- [Run Locally](#-run-locally)
- [Docker Deployment](#-docker-deployment)
- [Database Configuration](#️-database-configuration)
- [Testing and Evaluation](#-testing-and-evaluation)
- [Limitations](#️-limitations)
- [Roadmap](#-roadmap)
- [Author](#-author)

## 🔍 Overview

AI agents can execute multi-step tasks, call external tools, and interact with digital systems. As these systems become more autonomous, their activity needs to be observable, reviewable, and auditable.

**AgentTrace 3.0** is a prototype AI Agent Security Operations Centre (SOC). It brings behavioural feature extraction, machine-learning anomaly detection, risk classification, investigation workflows, incident management, and audit history into one operational dashboard.

The application is deployed on Render using Docker. Its production startup process automatically executes the security intelligence pipeline before launching the Streamlit dashboard.

For persistent incident and audit records, AgentTrace uses PostgreSQL through Neon when `DATABASE_URL` is configured. SQLite is available as a local fallback.

## ⚠️ The Problem

Unusual agent execution patterns can be difficult to identify by manually reviewing event logs.

Potential warning signs include:

- Repeated or excessive actions.
- Unusually high action rates.
- Irregular timing between actions.
- Repetitive behaviour that may indicate execution loops.
- Unusual tool-use patterns.

Without structured monitoring, analysts may struggle to identify sessions that warrant review, understand the behavioural signals behind an alert, and document investigation decisions consistently.

## 💡 The Solution

AgentTrace analyses behavioural indicators extracted from agent-session events.

An Isolation Forest model identifies sessions that differ from learned behavioural patterns. Risk classification and investigation workflows then help an analyst prioritise and document the review.

AgentTrace supports **human-led security investigation**. An anomaly flag is a signal for further review, not proof of malicious activity.

## 🚀 Key Capabilities

### 1. Behavioural Anomaly Detection

- Extracts behavioural features from agent-session events.
- Uses an Isolation Forest model to identify anomalous sessions.
- Calculates anomaly scores to support investigation.
- Highlights sessions that differ from the observed behavioural baseline.

### 2. Risk Classification and Prioritisation

- Assigns risk-severity categories to sessions.
- Uses behavioural indicators such as action rate and repeated-action ratio.
- Presents suspicious sessions in a prioritised investigation queue.

### 3. Security Operations Dashboard

- Summarises session counts and anomaly metrics.
- Visualises risk classifications and incident-status distribution.
- Supports filtering by risk level, detection result, incident status, and session search.

### 4. Security Investigation Centre

- Allows an analyst to select a session for investigation.
- Presents behavioural evidence and identified threat categories.
- Displays risk classification, anomaly result, and investigation priority.
- Provides supporting feature and recommendation views.

### 5. Incident Management

- Records analyst names and investigation notes.
- Supports incident-status updates, including investigation and resolution.
- Stores incident details and timestamps.

### 6. Audit History and Reporting

- Records incident creation and investigation updates.
- Tracks status changes and analyst activity.
- Provides downloadable risk, threat-investigation, and incident-register reports.

## ⚙️ How It Works

1. **Event input** — AgentTrace reads the available agent-session event dataset.
2. **Feature extraction** — Behavioural indicators are calculated from session events.
3. **Anomaly detection** — Isolation Forest identifies sessions that differ from learned behavioural patterns.
4. **Risk classification** — Sessions are assigned risk levels to support investigation prioritisation.
5. **Security intelligence** — Behavioural explanations, recommendations, and threat investigation results are generated.
6. **Investigation** — An analyst reviews session evidence and records findings.
7. **Incident management** — The analyst updates incident status and records investigation or resolution details.
8. **Audit trail** — Investigation actions and status changes are stored for later review.

### Automated Production Startup

The Docker container executes the analysis pipeline before launching the dashboard:

```bash
python -m src.main
```

After successful pipeline execution, Streamlit starts:

```bash
streamlit run dashboard/app.py
```

This ensures the reports required by the dashboard are generated when the production container starts.

## 🏗️ System Architecture

The architecture below illustrates the main flow from agent event data through feature engineering and anomaly detection to security investigation, dashboard operations, persistent storage, and deployment.

\<p align="center">   \<img src="assets/AgentTrace_Architecture.svg" alt="AgentTrace 3.0 system architecture diagram" width="100%"> \</p>

### Architecture Layers

| Layer                 | Responsibility                                                  |
| --------------------- | --------------------------------------------------------------- |
| Event data            | Supplies agent-session activity for analysis                    |
| Feature engineering   | Converts event activity into behavioural features               |
| Anomaly detection     | Uses Isolation Forest to identify unusual sessions              |
| Security intelligence | Supports risk classification, explanations, and recommendations |
| Operations dashboard  | Presents monitoring, investigation, and incident workflows      |
| Persistence           | Stores incident and audit records in PostgreSQL or SQLite       |
| Containerisation      | Packages the application using Docker                           |
| Deployment            | Hosts the containerised application on Render                   |

## 🧰 Technology Stack

| Technology                       | Role                                       |
| -------------------------------- | ------------------------------------------ |
| Python                           | Core application and data processing       |
| Pandas                           | Data manipulation and behavioural analysis |
| NumPy                            | Numerical operations                       |
| Scikit-learn                     | Machine-learning anomaly detection         |
| Isolation Forest                 | Unsupervised anomaly-detection algorithm   |
| Streamlit                        | Interactive security dashboard             |
| Plotly                           | Data visualisation                         |
| PostgreSQL (Neon)                | Persistent incident and audit storage      |
| SQLite                           | Local database fallback                    |
| Docker                           | Application containerisation               |
| GitHub Container Registry (GHCR) | Container image hosting                    |
| Render                           | Hosted application deployment              |

## 📁 Repository Structure

```text
AgentTrace/
├── assets/
│   ├── agenttrace-dashboard.webp
│   └── AgentTrace_Architecture.svg
│
├── dashboard/
│   └── app.py
│
├── data/
│   └── processed/
│
├── evaluation/
│   ├── evaluate_holdout.py
│   ├── holdout_predictions.csv
│   └── inspect_false_positives.py
│
├── src/
│   ├── features/
│   │   ├── extract.py
│   │   └── generate_synthetic_data.py
│   │
│   ├── models/
│   │   ├── explain.py
│   │   ├── predict.py
│   │   ├── recommendation_engine.py
│   │   ├── risk_classifier.py
│   │   ├── security_recommender.py
│   │   ├── threat_investigator.py
│   │   └── train.py
│   │
│   └── main.py
│
├── tests/
│   └── test_features.py
│
├── .dockerignore
├── .gitignore
├── Dockerfile
├── requirements.txt
├── requirements-prod.txt
└── README.md
```

This is a focused overview of the main application files. Additional data, model artefacts, configuration, and evaluation utilities may also be present.

## 🌐 Live Demonstration

### [Launch AgentTrace 3.0](https://agenttrace-y2lq.onrender.com)

The deployed demonstration includes:

1. Security posture overview.
2. Threat and anomaly visualisations.
3. Prioritised investigation queue.
4. Behavioural evidence and threat categories.
5. Incident management workspace.
6. Incident audit history.
7. Security and incident report exports.

### Demonstration Scenario

A reviewer can explore the application using the following workflow:

1. Open the security dashboard.
2. Review monitored sessions and detected anomalies.
3. Select a suspicious session from the investigation centre.
4. Examine its behavioural evidence and risk classification.
5. Review the recommended security actions.
6. Open incident management to inspect the investigation record.
7. Review the audit history to see recorded investigation events and status changes.

> **Hosting note:** The application is hosted on a Render free instance. The service may spin down after inactivity, so the first request after a period of inactivity can take longer to load.

## 💻 Run Locally

### Prerequisites

- Python 3.11.
- Git.
- A terminal or PowerShell.
- Project dependencies listed in `requirements.txt`.

### 1. Clone the Repository

```bash
git clone https://github.com/Somceedigital/AgentTrace.git
cd AgentTrace
```

### 2. Create and Activate a Virtual Environment

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks script execution, you can temporarily allow activation scripts in the current terminal session:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Then activate the environment again.

**macOS / Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install Dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Configure the Database

For local use, AgentTrace can use its SQLite fallback.

To connect to PostgreSQL, set the `DATABASE_URL` environment variable using your own PostgreSQL connection string.

**Windows PowerShell — current terminal session**

```powershell
$env:DATABASE_URL = "postgresql://USERNAME:PASSWORD@HOST/DATABASE?sslmode=require"
```

Use your actual database connection string locally. Never commit real credentials, `.env` files, or secrets to GitHub.

### 5. Run the Security Intelligence Pipeline

Before launching the dashboard, generate the reports:

```bash
python -m src.main
```

Wait for the pipeline to complete successfully.

### 6. Start the Dashboard

```bash
streamlit run dashboard/app.py
```

Open the local address printed in the terminal by Streamlit.

## 🐳 Docker Deployment

AgentTrace is packaged as a Docker image and deployed through Render using GitHub Container Registry.

### Build the Docker Image

```bash
docker build -t ghcr.io/somceedigital/agenttrace:latest .
```

### Run the Container Locally

```bash
docker run -p 8501:8501 --env-file .env ghcr.io/somceedigital/agenttrace:latest
```

The `.env` file should contain your private database configuration. Do not include it in the Docker image or commit it to GitHub.

### Push the Image to GHCR

```bash
docker push ghcr.io/somceedigital/agenttrace:latest
```

### Deploy on Render

1. Configure the Render web service to use the GHCR image.
2. Set the `DATABASE_URL` environment variable in Render.
3. Deploy the latest image reference.
4. Monitor deployment logs until the service reports Live.

The Docker startup command automatically runs the analysis pipeline before launching Streamlit.

## 🗄️ Database Configuration

AgentTrace supports two database modes:

### PostgreSQL

When `DATABASE_URL` is configured, the application connects to PostgreSQL.

The deployed instance uses Neon PostgreSQL for persistent incident and audit records.

### SQLite Fallback

When `DATABASE_URL` is not configured, the application uses SQLite for local operation.

This allows development and testing without requiring a hosted PostgreSQL database.

For hosted deployment, configure `DATABASE_URL` in the hosting provider's environment-variable settings. Keep the connection string private and out of source code, screenshots, and public documentation.

## 🧪 Testing and Evaluation

### Automated Testing

The feature extraction test suite was executed successfully.

```powershell
python -m pytest tests/test_features.py -v
```

**Verified result:**

| Test                         |                       Result |
| ---------------------------- | ---------------------------: |
| Feature extraction tests     |                    10 passed |
| Python compilation check     |                       Passed |
| Dependency consistency check | No broken requirements found |

Additional verification included:

- Successful local dashboard startup.
- Successful analysis pipeline execution.
- Incident creation and status updates.
- Audit-history display.
- Direct Neon PostgreSQL persistence testing.
- Successful Docker image build and deployment.
- Successful live dashboard startup on Render.

### Initial Model Evaluation

The repository's initial holdout evaluation, using a small synthetic behavioural dataset, reported:

| Metric                                     | Reported Result |
| ------------------------------------------ | --------------: |
| Accuracy                                   |          72.22% |
| Suspicious holdout samples                 |               4 |
| Suspicious false negatives in this holdout |               0 |

These are initial prototype results from a small synthetic evaluation set. They should not be interpreted as production-level detection performance or evidence of generalisation to real-world agent traffic.

## ⚠️ Limitations

- Initial evaluation uses synthetic behavioural data.
- The holdout dataset is small.
- Detection performance requires validation against larger and more realistic agent-execution datasets.
- Risk classifications support analyst review and do not replace human security judgement.
- The current prototype is not a validated production security platform.
- The current demonstration analyses the available session dataset rather than providing a fully integrated real-time agent telemetry ingestion service.

## 🛣️ Roadmap

Potential next development steps include:

- Integrating live agent-execution logs and additional agent frameworks.
- Evaluating detection performance on larger, realistic datasets.
- Improving anomaly explanations and investigation recommendations.
- Expanding alerting and monitoring capabilities.
- Adding further model evaluation, testing, and security controls.
- Developing richer agent-telemetry ingestion and monitoring capabilities.

## 👨‍💻 Author

**Somceedigital**

- GitHub: [Somceedigital](https://github.com/Somceedigital)
- Project repository: [AgentTrace](https://github.com/Somceedigital/AgentTrace)
- Live application: [AgentTrace 3.0](https://agenttrace-y2lq.onrender.com)

---

\<div align="center">

**AgentTrace 3.0 — Making AI agent behaviour easier to detect, investigate, and audit.**

*Built as a hackathon project.*

\</div>
