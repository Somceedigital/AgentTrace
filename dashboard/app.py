"""
AgentTrace 3.0 - AI Agent Security Operations Centre

Run from project root:
    streamlit run dashboard/app.py

Reads:
    data/processed/risk_report.csv
    data/processed/threat_investigation_report.csv

Stores:
    data/processed/agenttrace_incidents.db
"""

from __future__ import annotations

import ast
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from dotenv import load_dotenv

import pandas as pd
import plotly.express as px
import streamlit as st


# ============================================================
# CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="AgentTrace | Security Operations Centre",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

ROOT = Path(__file__).resolve().parents[1]

load_dotenv(ROOT / ".env")

DATABASE_URL = os.getenv("DATABASE_URL")

DATA_DIR = ROOT / "data" / "processed"

RISK_PATH = DATA_DIR / "risk_report.csv"
THREAT_PATH = DATA_DIR / "threat_investigation_report.csv"
DATABASE_PATH = DATA_DIR / "agenttrace_incidents.db"

DATA_DIR.mkdir(parents=True, exist_ok=True)

RISK_COLORS = {
    "CRITICAL": "#EF4444",
    "HIGH": "#F97316",
    "MEDIUM": "#EAB308",
    "LOW": "#22C55E",
    "UNKNOWN": "#64748B",
}

PRIORITY_COLORS = {
    "URGENT": "#EF4444",
    "HIGH": "#F97316",
    "MEDIUM": "#EAB308",
    "LOW": "#22C55E",
}

STATUS_OPTIONS = [
    "OPEN",
    "ACKNOWLEDGED",
    "INVESTIGATING",
    "RESOLVED",
    "FALSE_POSITIVE",
]

STATUS_COLORS = {
    "OPEN": "#EF4444",
    "ACKNOWLEDGED": "#F97316",
    "INVESTIGATING": "#EAB308",
    "RESOLVED": "#22C55E",
    "FALSE_POSITIVE": "#64748B",
}

FEATURES = [
    "total_events",
    "instruction_count",
    "action_count",
    "mean_action_interval",
    "action_interval_std",
    "action_regularity",
    "mean_instruction_delay",
    "action_rate",
    "tool_use_count",
    "unique_tools",
    "repeated_action_ratio",
]

PRIORITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "UNKNOWN": 4,
}

INVESTIGATION_ORDER = {
    "URGENT": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
}


# ============================================================
# INTERFACE DESIGN
# ============================================================

st.markdown(
    """
    <style>
    .stApp {
        background: #0B1120;
        color: #E5E7EB;
    }

    [data-testid="stHeader"] {
        background: #0B1120;
    }

    [data-testid="stSidebar"] {
        background: #111C30;
    }

    .block-container {
        max-width: 1650px;
        padding-top: 1.5rem;
        padding-bottom: 3rem;
    }

    h1, h2, h3, h4 {
        color: #F8FAFC !important;
    }

    p, label {
        color: #CBD5E1;
    }

    [data-testid="stMetric"] {
        background: #162238;
        border: 1px solid #2B3D56;
        padding: 17px;
        border-radius: 13px;
    }

    [data-testid="stMetricLabel"] {
        color: #94A3B8 !important;
    }

    [data-testid="stMetricValue"] {
        color: #38BDF8 !important;
        font-weight: 750;
    }

    [data-testid="stDataFrame"] {
        border: 1px solid #2B3D56;
        border-radius: 10px;
    }

    div[data-testid="stExpander"] {
        background: #111C30;
        border: 1px solid #2B3D56;
        border-radius: 10px;
    }

    .stButton button,
    .stDownloadButton button {
        border-radius: 9px;
        font-weight: 650;
    }

    hr {
        border-color: #2B3D56;
    }

    .incident-banner {
        background: #351D27;
        border: 1px solid #EF4444;
        border-radius: 12px;
        padding: 16px;
        margin-bottom: 15px;
    }

    .section-caption {
        color: #94A3B8;
        font-size: 12px;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


# ============================================================
# DATABASE: INCIDENT MANAGEMENT
# ============================================================

class DatabaseConnection:
    def __init__(self, connection, is_postgres=False):
        self.connection = connection
        self.is_postgres = is_postgres

    def execute(self, query, params=()):
        if self.is_postgres:
            query = query.replace("?", "%s")
        return self.connection.execute(query, params)

    def commit(self):
        self.connection.commit()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            if exc_type:
                self.connection.rollback()
            else:
                self.connection.commit()
        finally:
            self.connection.close()

def get_connection():
    if DATABASE_URL:
        connection = psycopg.connect(
            DATABASE_URL,
            row_factory=dict_row,
            connect_timeout=10,
        )
        return DatabaseConnection(connection, is_postgres=True)

    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=30,
    )
    connection.row_factory = sqlite3.Row

    return DatabaseConnection(connection)

def initialize_database():

    is_postgres = bool(DATABASE_URL)

    with get_connection() as conn:

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                session_id TEXT PRIMARY KEY,
                incident_status TEXT NOT NULL DEFAULT 'OPEN',
                analyst_name TEXT DEFAULT '',
                analyst_notes TEXT DEFAULT '',
                resolution_summary TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                resolved_at TEXT DEFAULT '',
                is_current INTEGER NOT NULL DEFAULT 1
            )
            """
        )

        # Migrate databases created by earlier AgentTrace versions.
        if is_postgres:
            columns = {
                row["column_name"]
                for row in conn.execute(
                    """
                    SELECT column_name
                    FROM information_schema.columns
                    WHERE table_name = 'incidents'
                    """
                ).fetchall()
            }
        else:
            columns = {
                row["name"]
                for row in conn.execute(
                    "PRAGMA table_info(incidents)"
                ).fetchall()
            }

        if "is_current" not in columns:
            conn.execute(
                """
                ALTER TABLE incidents
                ADD COLUMN is_current INTEGER NOT NULL DEFAULT 1
                """
            )

        if is_postgres:
            audit_id_type = "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY"
        else:
            audit_id_type = "INTEGER PRIMARY KEY AUTOINCREMENT"

        conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS incident_audit (
                id {audit_id_type},
                session_id TEXT NOT NULL,
                action TEXT NOT NULL,
                analyst_name TEXT DEFAULT '',
                details TEXT DEFAULT '',
                timestamp TEXT NOT NULL
            )
            """
        )

        conn.commit()


def utc_now():

    return datetime.now(timezone.utc).isoformat()


def record_audit(
    session_id,
    action,
    analyst,
    details="",
):

    with get_connection() as conn:

        conn.execute(
            """
            INSERT INTO incident_audit (
                session_id,
                action,
                analyst_name,
                details,
                timestamp
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                session_id,
                action,
                analyst,
                details,
                utc_now(),
            ),
        )

        conn.commit()


def synchronize_incidents(data):

    """
    Reconcile incident records against the current report.

    Current qualifying sessions are marked is_current=1.
    Old/non-qualifying records remain in SQLite as history,
    but are excluded from current incident counts and views.
    Analyst status, notes, and resolution are never overwritten.
    """

    required = {"session_id", "anomaly_label", "risk_level"}
    missing = required - set(data.columns)

    if missing:
        raise ValueError(
            "Cannot synchronize incidents; report is missing: "
            + ", ".join(sorted(missing))
        )

    normalized = data.copy()
    normalized["session_id"] = (
        normalized["session_id"].fillna("").astype(str).str.strip()
    )
    normalized["anomaly_label"] = (
        normalized["anomaly_label"].fillna("").astype(str).str.upper().str.strip()
    )
    normalized["risk_level"] = (
        normalized["risk_level"].fillna("").astype(str).str.upper().str.strip()
    )

    relevant = normalized[
        (normalized["anomaly_label"] == "ANOMALY")
        | (normalized["risk_level"].isin(["HIGH", "CRITICAL"]))
    ].drop_duplicates("session_id", keep="last")

    now = utc_now()

    with get_connection() as conn:

        # Mark records from previous report versions as historical first.
        conn.execute("UPDATE incidents SET is_current = 0")

        for _, row in relevant.iterrows():

            session_id = row["session_id"]

            if not session_id or session_id == "UNKNOWN":
                continue

            existing = conn.execute(
                "SELECT session_id FROM incidents WHERE session_id = ?",
                (session_id,),
            ).fetchone()

            if existing is None:

                conn.execute(
                    """
                    INSERT INTO incidents (
                        session_id, incident_status, created_at,
                        updated_at, is_current
                    )
                    VALUES (?, 'OPEN', ?, ?, 1)
                    """,
                    (session_id, now, now),
                )

                conn.execute(
                    """
                    INSERT INTO incident_audit (
                        session_id, action, analyst_name, details, timestamp
                    )
                    VALUES (?, 'INCIDENT_CREATED', 'SYSTEM', ?, ?)
                    """,
                    (
                        session_id,
                        "Incident generated because the current report "
                        "identified an anomaly or HIGH/CRITICAL risk.",
                        now,
                    ),
                )

            else:
                # Reactivate existing record without resetting analyst status.
                conn.execute(
                    """
                    UPDATE incidents
                    SET is_current = 1
                    WHERE session_id = ?
                    """,
                    (session_id,),
                )

        conn.commit()


def get_incident(session_id, current_only=True):

    with get_connection() as conn:

        if current_only:
            result = conn.execute(
                """
                SELECT *
                FROM incidents
                WHERE session_id = ? AND is_current = 1
                """,
                (session_id,),
            ).fetchone()
        else:
            result = conn.execute(
                """
                SELECT *
                FROM incidents
                WHERE session_id = ?
                """,
                (session_id,),
            ).fetchone()

    return dict(result) if result else None


def update_incident(
    session_id,
    status,
    analyst,
    notes,
    resolution,
):

    status = str(status).strip().upper()

    if status not in STATUS_OPTIONS:
        raise ValueError(f"Unsupported incident status: {status}")

    now = utc_now()
    closed_statuses = {"RESOLVED", "FALSE_POSITIVE"}

    with get_connection() as conn:

        previous = conn.execute(
            "SELECT * FROM incidents WHERE session_id = ?",
            (session_id,),
        ).fetchone()

        if previous is None:
            raise ValueError(
                f"No incident record exists for session {session_id}."
            )

        previous = dict(previous)
        old_status = previous["incident_status"]

        if status in closed_statuses:
            resolved_at = previous.get("resolved_at") or now
        elif old_status in closed_statuses:
            # Reopened: clear the current resolution timestamp.
            # The previous closure remains documented in the audit trail.
            resolved_at = ""
        else:
            resolved_at = previous.get("resolved_at") or ""

        conn.execute(
            """
            UPDATE incidents
            SET incident_status = ?,
                analyst_name = ?,
                analyst_notes = ?,
                resolution_summary = ?,
                updated_at = ?,
                resolved_at = ?
            WHERE session_id = ?
            """,
            (
                status,
                analyst,
                notes,
                resolution,
                now,
                resolved_at,
                session_id,
            ),
        )

        if old_status != status:
            conn.execute(
                """
                INSERT INTO incident_audit (
                    session_id, action, analyst_name, details, timestamp
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    f"STATUS_CHANGED: {old_status} -> {status}",
                    analyst,
                    resolution or notes,
                    now,
                ),
            )

        conn.execute(
            """
            INSERT INTO incident_audit (
                session_id, action, analyst_name, details, timestamp
            )
            VALUES (?, 'INVESTIGATION_UPDATED', ?, ?, ?)
            """,
            (session_id, analyst, notes, now),
        )

        # One transaction commits status, notes, resolution and audit events.
        conn.commit()


def get_all_incidents(current_only=False):

    query = "SELECT * FROM incidents"
    if current_only:
        query += " WHERE is_current = 1"
    query += " ORDER BY updated_at DESC"

    with get_connection() as conn:
        rows = conn.execute(query).fetchall()

    return pd.DataFrame([dict(row) for row in rows])


def get_audit_history(session_id):

    with get_connection() as conn:

        rows = conn.execute(
            """
            SELECT *
            FROM incident_audit

            WHERE session_id = ?

            ORDER BY timestamp DESC
            """,
            (session_id,),
        ).fetchall()

    return pd.DataFrame(
        [dict(row) for row in rows]
    )


# ============================================================
# DATA HELPERS
# ============================================================

def parse_nested(value, default=None):

    if default is None:
        default = []

    if isinstance(value, (list, dict)):
        return value

    if value is None:
        return default

    try:
        if pd.isna(value):
            return default
    except (TypeError, ValueError):
        pass

    raw = str(value).strip()

    if not raw or raw.lower() in {
        "nan",
        "none",
        "null",
    }:
        return default

    for parser in (
        json.loads,
        ast.literal_eval,
    ):

        try:

            result = parser(raw)

            if isinstance(result, (list, dict)):
                return result

        except (
            ValueError,
            SyntaxError,
            TypeError,
        ):
            continue

    return default


@st.cache_data(show_spinner=False)
def load_reports(
    risk_path,
    risk_mtime,
    threat_path,
    threat_mtime,
):

    risk = pd.read_csv(risk_path)

    threat = (
        pd.read_csv(threat_path)
        if Path(threat_path).exists()
        else pd.DataFrame()
    )

    return risk, threat


def get_incident_rank(row):

    risk_rank = PRIORITY_ORDER.get(
        str(row["risk_level"]).upper(),
        4,
    )

    investigation_rank = INVESTIGATION_ORDER.get(
        str(row["investigation_priority"]).upper(),
        3,
    )

    anomaly_rank = (
        0
        if str(row["anomaly_label"]).upper() == "ANOMALY"
        else 1
    )

    return (
        risk_rank,
        investigation_rank,
        anomaly_rank,
    )


def get_most_important_incident(data):

    incidents = data[
        (
            data["anomaly_label"] == "ANOMALY"
        )
        |
        (
            data["risk_level"].isin(
                ["CRITICAL", "HIGH"]
            )
        )
    ].copy()

    if incidents.empty:
        return None

    incidents["_priority"] = incidents.apply(
        get_incident_rank,
        axis=1,
    )

    incidents = incidents.sort_values(
        "_priority"
    )

    return incidents.iloc[0]["session_id"]


def display_evidence(evidence):

    if not evidence:

        st.info(
            "No rule-based evidence was recorded. "
            "If the ML model detected an anomaly, "
            "review the model score and session context."
        )

        return

    evidence_df = pd.DataFrame(evidence)

    columns = [
        "indicator",
        "feature",
        "observed_value",
        "threshold",
        "operator",
        "severity",
        "description",
    ]

    available = [
        col
        for col in columns
        if col in evidence_df.columns
    ]

    st.dataframe(
        evidence_df[available]
        if available
        else evidence_df,
        width="stretch",
        hide_index=True,
    )


# ============================================================
# INITIALIZE APPLICATION
# ============================================================

initialize_database()


# ============================================================
# SIDEBAR
# ============================================================

st.sidebar.title("🛡️ AgentTrace")

st.sidebar.caption(
    "AI Agent Security Operations Centre"
)

st.sidebar.divider()

if st.sidebar.button(
    "↻ Refresh reports",
    width="stretch",
):

    st.cache_data.clear()

    st.rerun()


# ============================================================
# LOAD DATA
# ============================================================

if not RISK_PATH.exists():

    st.title("🛡️ AgentTrace 3.0")

    st.error(
        "Risk report not found. "
        "Run the main analysis pipeline first."
    )

    st.code(
        "python -m src.main",
        language="powershell",
    )

    st.stop()


risk_mtime = RISK_PATH.stat().st_mtime

threat_mtime = (
    THREAT_PATH.stat().st_mtime
    if THREAT_PATH.exists()
    else 0.0
)

try:

    df, threat_df = load_reports(
        str(RISK_PATH),
        risk_mtime,
        str(THREAT_PATH),
        threat_mtime,
    )

except Exception as exc:

    st.error(
        f"Unable to load security reports: {exc}"
    )

    st.stop()


if df.empty:

    st.warning(
        "The risk report contains no sessions."
    )

    st.stop()


# ============================================================
# NORMALIZE REPORT
# ============================================================

defaults = {
    "risk_level": "UNKNOWN",
    "anomaly_label": "UNKNOWN",
    "investigation_priority": "LOW",
    "investigation_status": "NOT_INVESTIGATED",
}

for col, default in defaults.items():

    if col not in df.columns:
        df[col] = default


id_col = next(
    (
        col
        for col in [
            "session_id",
            "agent_id",
            "session",
        ]
        if col in df.columns
    ),
    None,
)

if id_col is None:

    df["session_id"] = [
        f"SESSION_{i+1:03d}"
        for i in range(len(df))
    ]

else:

    df["session_id"] = (
        df[id_col]
        .fillna("UNKNOWN")
        .astype(str)
    )


for col in [
    "risk_level",
    "anomaly_label",
    "investigation_priority",
    "investigation_status",
]:

    df[col] = (
        df[col]
        .fillna("UNKNOWN")
        .astype(str)
        .str.strip()
        .str.upper()
    )


df["risk_level"] = df["risk_level"].replace(
    {"MODERATE": "MEDIUM"}
)


# ============================================================
# MERGE THREAT INVESTIGATION DATA
# ============================================================

if not threat_df.empty:

    if "session_id" not in threat_df.columns:

        threat_df["session_id"] = [
            f"SESSION_{i+1:03d}"
            for i in range(len(threat_df))
        ]

    threat_df["session_id"] = (
        threat_df["session_id"]
        .fillna("UNKNOWN")
        .astype(str)
    )

    fields = [
        "threat_categories",
        "investigation_priority",
        "investigation_status",
        "evidence_count",
        "evidence",
        "investigation_summary",
        "recommended_actions",
        "investigated_at",
    ]

    fields = [
        col
        for col in fields
        if col in threat_df.columns
    ]

    if fields:

        lookup = threat_df[
            ["session_id"] + fields
        ].drop_duplicates(
            "session_id",
            keep="last",
        )

        original_columns = set(df.columns)

        df = df.merge(
            lookup,
            on="session_id",
            how="left",
            suffixes=("", "_threat"),
        )

        for col in fields:

            other = f"{col}_threat"

            if other not in df.columns:
                continue

            if col not in original_columns:

                df[col] = df[other]

            else:

                df[col] = df[col].where(
                    df[col].notna(),
                    df[other],
                )

            df.drop(
                columns=[other],
                inplace=True,
            )


# ============================================================
# SYNCHRONIZE INCIDENTS
# ============================================================

synchronize_incidents(df)

incident_records = get_all_incidents(current_only=True)

if not incident_records.empty:

    df = df.merge(
        incident_records[
            [
                "session_id",
                "incident_status",
                "analyst_name",
                "analyst_notes",
                "resolution_summary",
                "created_at",
                "updated_at",
                "resolved_at",
            ]
        ],
        on="session_id",
        how="left",
    )

else:

    df["incident_status"] = "NOT_OPENED"

    df["analyst_name"] = ""

    df["analyst_notes"] = ""

    df["resolution_summary"] = ""


df["incident_status"] = (
    df["incident_status"]
    .fillna("NOT_OPENED")
    .astype(str)
    .str.upper()
)


# ============================================================
# HEADER
# ============================================================

st.title("🛡️ AgentTrace 3.0")

st.subheader(
    "AI Agent Security Operations Centre"
)

st.caption(
    "Threat Detection · Investigation · Incident Management "
    "· Security Intelligence"
)

st.divider()


# ============================================================
# SIDEBAR FILTERS
# ============================================================

st.sidebar.markdown(
    "### Security filters"
)

risk_options = [
    level
    for level in [
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "UNKNOWN",
    ]
    if level in df["risk_level"].unique()
]

anomaly_options = sorted(
    df["anomaly_label"].unique().tolist()
)

status_options = sorted(
    df["incident_status"].unique().tolist()
)

selected_risks = st.sidebar.multiselect(
    "Risk level",
    risk_options,
    default=risk_options,
)

selected_anomalies = st.sidebar.multiselect(
    "Detection result",
    anomaly_options,
    default=anomaly_options,
)

selected_statuses = st.sidebar.multiselect(
    "Incident status",
    status_options,
    default=status_options,
)

search = st.sidebar.text_input(
    "Search session",
    placeholder="Session or agent ID",
)

filtered = df[
    df["risk_level"].isin(selected_risks)
    &
    df["anomaly_label"].isin(selected_anomalies)
    &
    df["incident_status"].isin(selected_statuses)
].copy()

if search.strip():

    mask = filtered.astype(str).apply(
        lambda col: col.str.contains(
            search.strip(),
            case=False,
            na=False,
            regex=False,
        )
    ).any(axis=1)

    filtered = filtered[mask]


# ============================================================
# SECURITY OVERVIEW
# ============================================================

total = len(df)

anomalies = int(
    (df["anomaly_label"] == "ANOMALY").sum()
)

critical = int(
    (df["risk_level"] == "CRITICAL").sum()
)

high = int(
    (df["risk_level"] == "HIGH").sum()
)

urgent = int(
    (df["investigation_priority"] == "URGENT").sum()
)

active_incidents = int(
    df["incident_status"].isin(
        ["OPEN", "ACKNOWLEDGED", "INVESTIGATING"]
    ).sum()
)

investigating = int(
    (df["incident_status"] == "INVESTIGATING").sum()
)

resolved = int(
    (
        df["incident_status"].isin(
            ["RESOLVED", "FALSE_POSITIVE"]
        )
    ).sum()
)

evidence_count = pd.to_numeric(
    df.get(
        "evidence_count",
        pd.Series(0, index=df.index),
    ),
    errors="coerce",
).fillna(0).sum()


st.markdown("### Security posture")

metrics = st.columns(6)

metrics[0].metric(
    "Sessions monitored",
    f"{total:,}",
    help="Number of sessions in the currently loaded risk report.",
)

metrics[1].metric(
    "Anomalies detected",
    f"{anomalies:,}",
    help="Sessions flagged by the anomaly detector. A flag is a review signal, not proof of malicious activity.",
)

metrics[2].metric(
    "Critical threats",
    f"{critical:,}",
    help="Sessions classified CRITICAL by the risk classifier; validate findings during investigation.",
)

metrics[3].metric(
    "Urgent investigations",
    f"{urgent:,}",
    help="Sessions assigned URGENT investigation priority by the threat investigation report.",
)

metrics[4].metric(
    "Active incidents",
    f"{active_incidents:,}",
    help="Current qualifying incidents in OPEN, ACKNOWLEDGED, or INVESTIGATING status.",
)

metrics[5].metric(
    "Resolved incidents",
    f"{resolved:,}",
    help="Current qualifying incidents marked RESOLVED or FALSE_POSITIVE.",
)


if critical:

    st.error(
        f"🚨 {critical} critical security finding(s) "
        "require immediate human review."
    )

elif anomalies:

    st.warning(
        f"{anomalies} anomalous session(s) detected. "
        "Review the investigation queue."
    )

else:

    st.success(
        "No anomalous sessions are currently recorded."
    )


st.divider()


# ============================================================
# THREAT LANDSCAPE
# ============================================================

st.markdown(
    "### Threat intelligence overview"
)

left, right = st.columns(2)

risk_counts = (
    df["risk_level"]
    .value_counts()
    .reindex(
        [
            "CRITICAL",
            "HIGH",
            "MEDIUM",
            "LOW",
            "UNKNOWN",
        ],
        fill_value=0,
    )
    .rename_axis("Risk level")
    .reset_index(name="Sessions")
)

with left:

    fig = px.pie(
        risk_counts[
            risk_counts["Sessions"] > 0
        ],
        names="Risk level",
        values="Sessions",
        hole=0.65,
        color="Risk level",
        color_discrete_map=RISK_COLORS,
        title="Risk classification",
    )

    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(
            t=55,
            b=10,
            l=10,
            r=10,
        ),
        legend_title_text="",
    )

    st.plotly_chart(
        fig,
        width="stretch",
    )


with right:

    status_counts = (
        df["incident_status"]
        .value_counts()
        .rename_axis("Incident status")
        .reset_index(name="Sessions")
    )

    fig2 = px.bar(
        status_counts,
        x="Incident status",
        y="Sessions",
        color="Incident status",
        text="Sessions",
        color_discrete_map=STATUS_COLORS,
        title="Session incident status distribution",
    )

    fig2.update_traces(
        textposition="outside"
    )

    fig2.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        showlegend=False,
    )

    st.plotly_chart(
        fig2,
        width="stretch",
    )


st.divider()


# ============================================================
# PRIORITIZED INVESTIGATION QUEUE
# ============================================================

st.markdown(
    "### 🚨 Prioritized investigation queue"
)

queue = filtered[
    (
        filtered["anomaly_label"] == "ANOMALY"
    )
    |
    (
        filtered["risk_level"].isin(
            ["CRITICAL", "HIGH"]
        )
    )
].copy()


if queue.empty:

    st.info(
        "No incidents match the selected filters."
    )

else:

    queue["_priority"] = queue.apply(
        get_incident_rank,
        axis=1,
    )

    queue = queue.sort_values(
        "_priority"
    )

    queue_cols = [
        col
        for col in [
            "session_id",
            "risk_level",
            "anomaly_label",
            "investigation_priority",
            "incident_status",
            "evidence_count",
            "anomaly_score",
            "risk_score",
        ]
        if col in queue.columns
    ]

    st.dataframe(
        queue[queue_cols],
        width="stretch",
        hide_index=True,
        height=260,
    )


# ============================================================
# INVESTIGATION CENTRE
# ============================================================

st.divider()

st.markdown(
    "### 🔬 Security investigation centre"
)

if filtered.empty:

    st.info(
        "No sessions match your current filters."
    )

else:

    filtered["_priority"] = filtered.apply(
        get_incident_rank,
        axis=1,
    )

    ordered = filtered.sort_values(
        "_priority"
    )

    session_ids = (
        ordered["session_id"]
        .astype(str)
        .tolist()
    )

    # Automatically select the highest-priority incident.
    # Preserve analyst selection during normal reruns.

    default_session = session_ids[0]

    if (
        "selected_session" not in st.session_state
        or st.session_state.selected_session not in session_ids
    ):

        st.session_state.selected_session = (
            default_session
        )

    selected_id = st.selectbox(
        "Select session to investigate",
        session_ids,
        index=session_ids.index(
            st.session_state.selected_session
        ),
        key="investigation_session_selector",
    )

    st.session_state.selected_session = selected_id

    row = ordered[
        ordered["session_id"].astype(str) == selected_id
    ].iloc[0]

    incident = get_incident(selected_id, current_only=True)

    incident_status = str(row["incident_status"]).upper()

    if incident_status == "RESOLVED":
        banner_title = "INCIDENT RESOLVED"
    elif incident_status == "INVESTIGATING":
        banner_title = "ACTIVE INVESTIGATION"
    elif incident_status == "OPEN":
        banner_title = "OPEN INCIDENT"
    else:
        banner_title = "INCIDENT STATUS"

    st.markdown(
        f"""
        <div class="incident-banner">
           <strong>{banner_title}</strong><br>
            Session: {selected_id}<br>
            Risk: {row['risk_level']} |
            Priority: {row['investigation_priority']} |
            Status: {row['incident_status']}
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Classification

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Risk classification",
        str(row["risk_level"]),
    )

    col2.metric(
        "Anomaly result",
        str(row["anomaly_label"]),
    )

    col3.metric(
        "Investigation priority",
        str(row["investigation_priority"]),
    )

    st.divider()

    # Investigation tabs

    tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs(
        [
            "Evidence",
            "AI investigation",
            "Feature profile",
            "Recommended actions",
            "Incident management",
            "Audit history",
        ]
    )

    # --------------------------------------------------------
    # TAB 1: EVIDENCE
    # --------------------------------------------------------

    with tab1:

        st.markdown(
            "#### Behavioural evidence"
        )

        evidence = parse_nested(
            row.get("evidence", []),
            [],
        )

        display_evidence(evidence)

        categories = parse_nested(
            row.get("threat_categories", []),
            [],
        )

        if categories:

            st.markdown(
                "#### Identified threat categories"
            )

            for category in categories:

                st.warning(
                    str(category)
                )

        st.write(
            f"**Evidence indicators:** "
            f"{row.get('evidence_count', 0)}"
        )

    # --------------------------------------------------------
    # TAB 2: AI INVESTIGATION
    # --------------------------------------------------------

    with tab2:

        st.markdown(
            "#### Investigation summary"
        )

        summary = row.get(
            "investigation_summary",
            "",
        )

        if pd.notna(summary) and str(summary).strip():

            st.write(str(summary))

        else:

            explanation = row.get(
                "explanation",
                "No behavioural explanation was recorded.",
            )

            st.write(str(explanation))

        if (
            row["anomaly_label"] == "ANOMALY"
            and not evidence
        ):

            st.warning(
                "The ML model flagged this session, "
                "but no configured behavioural rule was triggered. "
                "Manual review is recommended."
            )

        st.markdown(
            "#### Investigation state"
        )

        st.write(
            f"**Status:** {row['incident_status']}"
        )

        st.write(
            f"**Created:** "
            f"{incident['created_at'] if incident else 'Not recorded'}"
        )

        st.write(
            f"**Last updated:** "
            f"{incident['updated_at'] if incident else 'Not recorded'}"
        )

    # --------------------------------------------------------
    # TAB 3: FEATURE PROFILE
    # --------------------------------------------------------

    with tab3:

        st.markdown(
            "#### Behavioural measurements"
        )

        available = [
            feature
            for feature in FEATURES
            if feature in row.index
        ]

        if available:

            values = pd.DataFrame(
                {
                    "Feature": available,
                    "Observed value": [
                        pd.to_numeric(
                            pd.Series([row[feature]]),
                            errors="coerce",
                        ).iloc[0]
                        for feature in available
                    ],
                }
            ).dropna()

            if not values.empty:

                chart = px.bar(
                    values,
                    x="Feature",
                    y="Observed value",
                    title="Observed behavioural measurements",
                )

                chart.update_layout(
                    template="plotly_dark",
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    xaxis_tickangle=-35,
                )

                st.plotly_chart(
                    chart,
                    width="stretch",
                )

                st.dataframe(
                    values,
                    width="stretch",
                    hide_index=True,
                )

            else:

                st.info(
                    "No numeric measurements are available."
                )

        else:

            st.info(
                "No recognised behavioural features found."
            )

    # --------------------------------------------------------
    # TAB 4: RECOMMENDED ACTIONS
    # --------------------------------------------------------

    with tab4:

        st.markdown(
            "#### Recommended security actions"
        )

        actions = parse_nested(
            row.get("recommended_actions", []),
            [],
        )

        if actions:

            for index, action in enumerate(
                actions,
                start=1,
            ):

                st.markdown(
                    f"**{index}.** {action}"
                )

        else:

            recommendations = row.get(
                "recommendations",
                "",
            )

            if (
                pd.notna(recommendations)
                and str(recommendations).strip()
            ):

                st.write(str(recommendations))

            else:

                st.info(
                    "No security recommendations were recorded."
                )

        st.caption(
            "Recommendations are decision support. "
            "Validate proposed actions against operational context."
        )

    # --------------------------------------------------------
    # TAB 5: INCIDENT MANAGEMENT
    # --------------------------------------------------------

    with tab5:

        st.markdown(
            "#### Incident management workspace"
        )

        if incident is None:

            st.info(
                "This session does not currently have an incident record."
            )

        else:

            with st.form(
                key=f"incident_form_{selected_id}"
            ):

                analyst = st.text_input(
                    "Security analyst",
                    value=incident["analyst_name"] or "",
                    placeholder="Enter analyst name",
                )

                current_status = incident[
                    "incident_status"
                ]

                status_index = (
                    STATUS_OPTIONS.index(current_status)
                    if current_status in STATUS_OPTIONS
                    else 0
                )

                new_status = st.selectbox(
                    "Incident status",
                    STATUS_OPTIONS,
                    index=status_index,
                )

                notes = st.text_area(
                    "Investigation notes",
                    value=incident["analyst_notes"] or "",
                    height=130,
                    placeholder=(
                        "Document your investigation findings..."
                    ),
                )

                resolution = st.text_area(
                    "Resolution summary",
                    value=incident["resolution_summary"] or "",
                    height=100,
                    placeholder=(
                        "Explain the resolution or action taken..."
                    ),
                )

                submitted = st.form_submit_button(
                    "Save investigation",
                    width="stretch",
                )

                if submitted:

                    if not analyst.strip():

                        st.error(
                            "Enter the analyst name before saving."
                        )

                    elif (
                        new_status in [
                            "RESOLVED",
                            "FALSE_POSITIVE",
                        ]
                        and not resolution.strip()
                    ):

                        st.error(
                            "Provide a resolution summary "
                            "before closing this incident."
                        )

                    else:

                        update_incident(
                            selected_id,
                            new_status,
                            analyst.strip(),
                            notes,
                            resolution,
                        )

                        st.success(
                            "Incident investigation saved successfully."
                        )

                        st.rerun()

    # --------------------------------------------------------
    # TAB 6: AUDIT HISTORY
    # --------------------------------------------------------

    with tab6:

        st.markdown(
            "#### Incident audit history"
        )

        history = get_audit_history(
            selected_id
        )

        if history.empty:

            st.info(
                "No audit events recorded."
            )

        else:

           history_display = history[
    [
        "timestamp",
        "action",
        "analyst_name",
        "details",
    ]
].copy()

# Make timestamps easier to read
history_display["timestamp"] = (
    pd.to_datetime(
        history_display["timestamp"],
        errors="coerce",
    )
    .dt.strftime("%Y-%m-%d %H:%M:%S")
)

st.dataframe(
    history_display,
    width="stretch",
    hide_index=True,
    column_config={
        "timestamp": st.column_config.TextColumn(
            "Timestamp (UTC)",
            width="medium",
        ),
        "action": st.column_config.TextColumn(
            "Action",
            width="medium",
        ),
        "analyst_name": st.column_config.TextColumn(
            "Analyst",
            width="small",
        ),
        "details": st.column_config.TextColumn(
            "Details",
            width="large",
        ),
    },
)

# Allow the analyst to read the complete event details
with st.expander("Read full audit event details"):

    for _, event in history.iterrows():

        st.markdown(
            f"**{event.get('action', 'Audit event')}**"
        )

        st.caption(
            f"Timestamp: {event.get('timestamp', '')} | "
            f"Analyst: {event.get('analyst_name', '')}"
        )

        st.write(
            event.get(
                "details",
                "No additional details recorded.",
            )
        )

        st.divider()

    # Raw data

    with st.expander(
        "View complete session record"
    ):

        raw_record = row.drop(
            labels=["_priority"],
            errors="ignore",
        ).map(
            lambda value: str(value)
            if value is not None
            else ""
        )

        st.dataframe(
            raw_record.to_frame("Value"),
            width="stretch",
        )


# ============================================================
# INCIDENT MANAGEMENT OVERVIEW
# ============================================================

st.divider()

st.markdown(
    "### 📋 Current incident management overview"
)

all_incidents = get_all_incidents(current_only=True)

st.caption(
    "Only sessions currently flagged as ANOMALY or HIGH/CRITICAL risk "
    "appear here. Records from earlier reports remain in the incident "
    "register as history and do not inflate current KPIs."
)

if all_incidents.empty:

    st.info(
        "No incidents have been generated."
    )

else:

    incident_columns = [
        col
        for col in [
            "session_id",
            "incident_status",
            "analyst_name",
            "created_at",
            "updated_at",
            "resolved_at",
        ]
        if col in all_incidents.columns
    ]

    st.dataframe(
        all_incidents[incident_columns],
        width="stretch",
        hide_index=True,
        height=280,
    )


# ============================================================
# DOWNLOADS
# ============================================================

st.divider()

st.markdown(
    "### 📥 Security reports and audit exports"
)

d1, d2, d3 = st.columns(3)

with d1:

    st.download_button(
        "Download risk report",
        df.to_csv(index=False).encode("utf-8"),
        "agenttrace_risk_report.csv",
        "text/csv",
        width="stretch",
    )

with d2:

    if THREAT_PATH.exists():

        st.download_button(
            "Download threat report",
            THREAT_PATH.read_bytes(),
            "agenttrace_threat_report.csv",
            "text/csv",
            width="stretch",
        )

with d3:

    incident_register = get_all_incidents()

    if not incident_register.empty:

        st.download_button(
            "Download incident register",
            incident_register.to_csv(
                index=False
            ).encode("utf-8"),
            "agenttrace_incident_register.csv",
            "text/csv",
            width="stretch",
        )


# ============================================================
# FOOTER
# ============================================================

st.divider()

st.markdown(
    """
<div style="text-align:center; padding:20px 0;">
<h3>🛡️ AgentTrace 3.0</h3>
<p>AI Agent Security Operations Centre</p>
<p style="font-size:12px; color:#64748b;">
Threat Detection · Investigation · Incident Management · Security Intelligence
</p>
</div>
""",
    unsafe_allow_html=True,
)