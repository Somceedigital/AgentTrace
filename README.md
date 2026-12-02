# AgentTrace 3.0
### AI Agent Security Operations Centre

AgentTrace is an AI Agent Security Operations Centre designed to monitor agent behaviour, detect suspicious activity, investigate behavioural anomalies, and manage security incidents.

The project demonstrates how behavioural analytics and machine learning can help identify potentially unsafe or abnormal AI agent execution patterns and support structured security investigation.

---

## Problem Statement

As AI agents become capable of performing more actions and interacting with tools, monitoring their behaviour becomes increasingly important.

An agent may exhibit suspicious behavioural patterns such as:

- Repeated or excessive actions
- Unusually high action rates
- Irregular execution intervals
- Potential execution loops
- Abnormal tool usage patterns

Without behavioural monitoring, these patterns may be difficult to identify, investigate, and document.

## Solution

AgentTrace provides a security monitoring dashboard that analyses agent session behaviour, assigns risk levels, highlights suspicious sessions, and supports incident investigation.

It combines behavioural feature extraction, machine-learning-based anomaly detection, risk classification, and an incident management workflow in a single application.

## Key Features

### Behavioural Anomaly Detection
- Extracts behavioural features from agent session events.
- Uses an Isolation Forest model to identify anomalous behaviour.
- Calculates behavioural anomaly scores.
- Identifies sessions that deviate from expected patterns.

### Risk Classification
- Classifies suspicious sessions by risk severity.
- Uses behavioural indicators such as action rate and repeated action ratio.
- Supports prioritisation of sessions for investigation.

### Security Operations Dashboard
- Displays session and anomaly overview metrics.
- Provides visual summaries of detected anomalies.
- Presents suspicious sessions in an investigation queue.
- Helps analysts identify sessions requiring attention.

### Investigation Centre
- Displays behavioural evidence for selected sessions.
- Highlights suspicious execution patterns.
- Supports investigation of potential abnormal activity.

### Incident Management
- Supports incident status tracking.
- Allows analysts to record investigation notes.
- Maintains incident information using SQLite.
- Demonstrates incident progression through investigation and resolution.

### Audit History and Reporting
- Records incident workflow activity.
- Supports review of investigation history.
- Provides downloadable security and incident reports.

---

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application and data processing |
| Pandas | Data manipulation and analysis |
| NumPy | Numerical operations |
| Scikit-learn | Machine learning and anomaly detection |
| Isolation Forest | Behavioural anomaly detection |
| Streamlit | Interactive security dashboard |
| Plotly | Data visualisation |
| SQLite | Incident data persistence |

---

## Project Architecture

The project is organised into modules for behavioural feature extraction, model development, evaluation, dashboard functionality, and testing.

```text
AgentTrace/
│
├── .streamlit/
├── dashboard/
│   └── app.py
│
├── data/
│   ├── raw/
│   ├── processed/
│   └── evaluation/
│
├── evaluation/
│   ├── evaluate_holdout.py
│   └── inspect_false_positives.py
│
├── src/
│   ├── features/
│   │   ├── extract.py
│   │   └── generate_synthetic_data.py
│   │
│   ├── models/
│   │   ├── train.py
│   │   ├── predict.py
│   │   ├── risk_classifier.py
│   │   ├── explain.py
│   │   └── threat_investigator.py
│   │
│   └── main.py
│
├── tests/
├── README.md
├── requirements.txt
└── .gitignore
```

*Note: This is a simplified view of the project structure.*

---

## Installation and Setup

### Prerequisites

- Python 3.10 or a compatible Python version
- Git
- Visual Studio Code or another Python development environment

### 1. Clone the repository

```bash
git clone https://github.com/Somceedigital/AgentTrace.git
```

Navigate into the project directory:

```bash
cd AgentTrace
```

### 2. Create a virtual environment

For Windows PowerShell:

```powershell
python -m venv .venv
```

Activate the environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```powershell
pip install -r requirements.txt
```

### 4. Run the dashboard

```powershell
streamlit run dashboard/app.py
```

Streamlit will provide a local URL in the terminal. Open that URL in your browser to access the AgentTrace dashboard.

---

## Behavioural Analysis

AgentTrace extracts behavioural indicators from agent session events, including:

- Total events
- Instruction and action counts
- Action interval statistics
- Action rate
- Tool usage
- Repeated action ratio
- Behavioural regularity

These features are used to analyse session behaviour and identify patterns that may indicate anomalous execution.

The anomaly detection component uses Isolation Forest, while the risk classification and investigation components help interpret and prioritise suspicious sessions.

---

## Validation and Evaluation

AgentTrace was tested using a synthetic behavioural dataset and a holdout evaluation workflow.

The initial holdout evaluation produced:

| Metric | Result |
|---|---:|
| Accuracy | 72.22% |
| Suspicious holdout samples | 4 |
| Suspicious false negatives in this holdout | 0 |

The evaluation dataset was small and synthetic. These results demonstrate the project’s initial validation workflow, but they should not be interpreted as evidence of production-level detection performance.

Further evaluation using larger, realistic agent execution datasets is required.

---

## Project Demonstration

The AgentTrace demonstration showcases:

1. The security overview dashboard
2. Behavioural anomaly detection
3. Suspicious session investigation
4. Risk evidence and classification
5. Incident status management
6. Audit history
7. Security and incident report exports

**Demo video:** Add your final demonstration video link here if the hackathon requires a public video link.

---

## Current Limitations

- The project uses synthetic behavioural data for its initial evaluation.
- The current evaluation dataset is small.
- Anomaly detection results require further validation using real-world agent activity.
- Risk classifications are intended to support investigation, not replace human security review.
- The project is a hackathon prototype and has not been validated as a production security platform.

---

## Future Improvements

Potential future development includes:

- Evaluation using larger and more realistic agent behaviour datasets
- Integration with live agent execution logs
- Improved anomaly explanation and investigation support
- Expanded security monitoring and alerting
- Additional model evaluation and performance testing

---

## Hackathon Project

AgentTrace 3.0 demonstrates an approach to AI agent security monitoring by combining behavioural anomaly detection, risk prioritisation, investigation workflows, and incident management.

The goal is to make suspicious agent behaviour easier to identify, investigate, and document.

---

## Author

**Somceedigital**

GitHub: https://github.com/Somceedigital

Project repository: https://github.com/Somceedigital/AgentTrace
