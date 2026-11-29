
"""
AgentTrace 3.0 - Threat Intelligence Engine

Capabilities:
- Machine-learning anomaly integration
- Behavioural evidence extraction
- Threat indicator correlation
- Behavioural threat profiling
- Attack-pattern identification
- Explainable threat intelligence scoring
- Investigation priority assessment
- Evidence-based recommendations
- Batch investigation
- Structured CSV report export

The threat intelligence score is a transparent heuristic score,
not a calibrated probability of malicious activity.
"""

from datetime import datetime, timezone
from pathlib import Path
import json
import math

import pandas as pd

# ============================================================
# 1. CONFIGURATION
# ============================================================

THREAT_LEVELS = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}

ANOMALY_LABELS = {"ANOMALY", "-1", "TRUE"}
NORMAL_LABELS = {"NORMAL", "1", "FALSE"}

SEVERITY_WEIGHTS = {
    "CRITICAL": 30,
    "HIGH": 20,
    "MEDIUM": 10,
    "LOW": 5,
}

RISK_BASE_SCORES = {
    "CRITICAL": 40,
    "HIGH": 30,
    "MEDIUM": 20,
    "LOW": 5,
}

# ============================================================
# 2. BEHAVIOURAL THREAT RULES
# ============================================================

THREAT_RULES = {
    "tool_abuse": {
        "feature": "tool_use_count",
        "operator": "high",
        "threshold": 150,
        "description": "Unusually high tool invocation frequency.",
        "category": "ABNORMAL_TOOL_EXECUTION",
        "severity": "HIGH",
        "recommendation": (
            "Audit tool permissions and inspect tool execution logs."
        ),
    },

    "action_abuse": {
        "feature": "action_count",
        "operator": "high",
        "threshold": 150,
        "description": "Unusually high agent action volume.",
        "category": "EXCESSIVE_ACTION_EXECUTION",
        "severity": "HIGH",
        "recommendation": (
            "Investigate agent execution history and action frequency."
        ),
    },

    "instruction_anomaly": {
        "feature": "instruction_count",
        "operator": "high",
        "threshold": 100,
        "description": "Unusual instruction processing volume.",
        "category": "INSTRUCTION_ANOMALY",
        "severity": "MEDIUM",
        "recommendation": (
            "Inspect incoming instructions and unusual prompt patterns."
        ),
    },

    "repeated_actions": {
        "feature": "repeated_action_ratio",
        "operator": "high",
        "threshold": 0.70,
        "description": "Excessive repetition in agent actions.",
        "category": "POSSIBLE_EXECUTION_LOOP",
        "severity": "HIGH",
        "recommendation": (
            "Inspect repeated actions for unintended execution loops."
        ),
    },

    "irregular_timing": {
        "feature": "action_interval_std",
        "operator": "high",
        "threshold": 20,
        "description": "Unusual variation in agent action timing.",
        "category": "IRREGULAR_EXECUTION_PATTERN",
        "severity": "MEDIUM",
        "recommendation": (
            "Review execution timestamps and abnormal timing."
        ),
    },

    "rapid_execution": {
        "feature": "action_rate",
        "operator": "high",
        "threshold": 2.0,
        "description": "Unusually high agent action execution rate.",
        "category": "ABNORMAL_EXECUTION_RATE",
        "severity": "HIGH",
        "recommendation": (
            "Investigate rapid execution and verify expected behaviour."
        ),
    },

    "limited_tool_diversity": {
        "feature": "unique_tools",
        "operator": "low_or_equal",
        "threshold": 1,
        "description": "Unusually limited diversity of tools used.",
        "category": "RESTRICTED_TOOL_BEHAVIOUR",
        "severity": "MEDIUM",
        "recommendation": (
            "Review tool access patterns and verify expected restrictions."
        ),
    },

    "instruction_delay": {
        "feature": "mean_instruction_delay",
        "operator": "high",
        "threshold": 30,
        "description": "Unusual instruction processing delay.",
        "category": "INSTRUCTION_TIMING_ANOMALY",
        "severity": "MEDIUM",
        "recommendation": (
            "Inspect instruction processing delays and execution logs."
        ),
    },

    "instruction_action_imbalance": {
        "feature": None,
        "operator": "combined",
        "description": (
            "High instruction volume combined with unusually "
            "low agent action activity."
        ),
        "category": "INSTRUCTION_ACTION_IMBALANCE",
        "severity": "HIGH",
        "recommendation": (
            "Investigate instruction processing and stalled actions."
        ),
    },
}

FEATURE_THRESHOLDS = {
    "instruction_action_imbalance": {
        "instruction_min": 40,
        "action_max": 10,
    },
}

# ============================================================
# 3. THREAT PATTERN CORRELATION
# ============================================================

THREAT_PATTERNS = {
    "POSSIBLE_TOOL_EXECUTION_ABUSE": {
        "indicators": {
            "tool_abuse",
            "action_abuse",
        },
        "minimum_matches": 2,
        "description": (
            "High tool invocation and action volume occur together."
        ),
        "recommendation": (
            "Review tool permissions, execution history and action logs."
        ),
    },

    "POSSIBLE_EXECUTION_LOOP": {
        "indicators": {
            "repeated_actions",
            "rapid_execution",
        },
        "minimum_matches": 2,
        "description": (
            "Repeated actions coincide with rapid execution."
        ),
        "recommendation": (
            "Inspect repeated operations and consider execution limits."
        ),
    },

    "POSSIBLE_INSTRUCTION_EXECUTION_MISMATCH": {
        "indicators": {
            "instruction_action_imbalance",
            "instruction_anomaly",
        },
        "minimum_matches": 1,
        "description": (
            "Instruction processing may be disconnected "
            "from expected agent execution."
        ),
        "recommendation": (
            "Review instruction flow, execution progress and agent logs."
        ),
    },

    "POSSIBLE_TIMING_IRREGULARITY": {
        "indicators": {
            "irregular_timing",
            "rapid_execution",
            "instruction_delay",
        },
        "minimum_matches": 2,
        "description": (
            "Multiple timing indicators suggest unusual execution."
        ),
        "recommendation": (
            "Compare execution timestamps with the agent's normal profile."
        ),
    },
}

# ============================================================
# 4. SAFE NUMERIC AND NORMALISATION HELPERS
# ============================================================

def safe_float(value):
    """Return a finite float or None."""

    try:
        if pd.isna(value):
            return None

        number = float(value)

        if not math.isfinite(number):
            return None

        return number

    except (TypeError, ValueError, OverflowError):
        return None

def normalise_risk_level(risk_level):
    """Standardise risk classification."""

    if not isinstance(risk_level, str):
        raise TypeError("risk_level must be a string.")

    risk_level = risk_level.strip().upper()

    if risk_level == "MODERATE":
        risk_level = "MEDIUM"

    if risk_level not in THREAT_LEVELS:
        raise ValueError(
            f"Unsupported risk level: {risk_level}"
        )

    return risk_level

def normalise_anomaly_label(label):
    """Standardise ML anomaly labels."""

    if label is None:
        return "UNKNOWN"

    try:
        if pd.isna(label):
            return "UNKNOWN"
    except (TypeError, ValueError):
        return "UNKNOWN"

    label = str(label).strip().upper()

    if label in ANOMALY_LABELS:
        return "ANOMALY"

    if label in NORMAL_LABELS:
        return "NORMAL"

    return "UNKNOWN"

def is_missing_identifier(value):
    """Safely identify missing identifiers."""

    if value is None:
        return True

    try:
        return bool(pd.isna(value))
    except (TypeError, ValueError):
        return False

# ============================================================
# 5. EVIDENCE EXTRACTION
# ============================================================

def extract_threat_evidence(session):
    """Extract rule-based behavioural evidence."""

    if not isinstance(session, dict):
        raise TypeError("session must be a dictionary.")

    evidence = []
    categories = []
    recommendations = []

    feature_names = [
        "tool_use_count",
        "action_count",
        "instruction_count",
        "repeated_action_ratio",
        "action_interval_std",
        "action_rate",
        "unique_tools",
        "mean_instruction_delay",
    ]

    values = {
        name: safe_float(session.get(name))
        for name in feature_names
    }

    for rule_name, rule in THREAT_RULES.items():

        feature = rule["feature"]

        if feature is None:
            continue

        value = values.get(feature)

        if value is None:
            continue

        threshold = rule["threshold"]
        operator = rule["operator"]

        if operator == "high":
            detected = value > threshold

        elif operator == "low":
            detected = value < threshold

        elif operator == "low_or_equal":
            detected = value <= threshold

        else:
            detected = False

        if not detected:
            continue

        evidence.append({
            "indicator": rule_name,
            "feature": feature,
            "observed_value": value,
            "threshold": threshold,
            "operator": operator,
            "description": rule["description"],
            "severity": rule["severity"],
        })

        categories.append(rule["category"])
        recommendations.append(rule["recommendation"])

    # Combined instruction/action rule.

    instruction_count = values["instruction_count"]
    action_count = values["action_count"]

    thresholds = FEATURE_THRESHOLDS[
        "instruction_action_imbalance"
    ]

    imbalance_detected = (
        instruction_count is not None
        and action_count is not None
        and instruction_count >= thresholds["instruction_min"]
        and action_count <= thresholds["action_max"]
    )

    if imbalance_detected:

        rule = THREAT_RULES[
            "instruction_action_imbalance"
        ]

        evidence.append({
            "indicator": "instruction_action_imbalance",
            "feature": "instruction_count + action_count",
            "observed_value": {
                "instruction_count": instruction_count,
                "action_count": action_count,
            },
            "threshold": thresholds,
            "operator": "combined",
            "description": rule["description"],
            "severity": rule["severity"],
        })

        categories.append(rule["category"])
        recommendations.append(rule["recommendation"])

    return {
        "evidence": evidence,
        "threat_categories": list(dict.fromkeys(categories)),
        "recommendations": list(dict.fromkeys(recommendations)),
    }

# ============================================================
# 6. CORRELATE THREAT INDICATORS
# ============================================================

def correlate_threat_indicators(evidence):
    """
    Identify behavioural patterns from multiple indicators.

    These are investigative patterns, not confirmed attack labels.
    """

    indicator_names = {
        item.get("indicator")
        for item in evidence
        if isinstance(item, dict)
    }

    matched_patterns = []

    for pattern_name, pattern in THREAT_PATTERNS.items():

        matches = indicator_names.intersection(
            pattern["indicators"]
        )

        if len(matches) < pattern["minimum_matches"]:
            continue

        matched_patterns.append({
            "pattern": pattern_name,
            "matched_indicators": sorted(matches),
            "description": pattern["description"],
            "recommendation": pattern["recommendation"],
            "match_count": len(matches),
        })

    return matched_patterns

# ============================================================
# 7. BUILD BEHAVIOURAL THREAT PROFILE
# ============================================================

def build_threat_profile(session, evidence, patterns):
    """
    Create a readable behavioural profile for a session.
    """

    indicators = {
        item.get("indicator")
        for item in evidence
        if isinstance(item, dict)
    }

    profile = []

    if indicators.intersection({
        "tool_abuse",
        "action_abuse",
    }):
        profile.append("HIGH_EXECUTION_VOLUME")

    if indicators.intersection({
        "repeated_actions",
        "rapid_execution",
    }):
        profile.append("REPETITIVE_OR_RAPID_EXECUTION")

    if indicators.intersection({
        "instruction_anomaly",
        "instruction_action_imbalance",
    }):
        profile.append("INSTRUCTION_FLOW_ANOMALY")

    if indicators.intersection({
        "irregular_timing",
        "instruction_delay",
    }):
        profile.append("TIMING_ANOMALY")

    if indicators.intersection({
        "limited_tool_diversity",
    }):
        profile.append("LIMITED_TOOL_USAGE")

    if patterns:
        profile.append("CORRELATED_THREAT_PATTERN")

    if not profile:
        profile.append("NO_RULE_BASED_PROFILE")

    return list(dict.fromkeys(profile))

# ============================================================
# 8. EXPLAINABLE THREAT INTELLIGENCE SCORE
# ============================================================

def calculate_threat_intelligence_score(
    risk_level,
    anomaly_label,
    evidence,
    patterns,
):
    """
    Calculate a transparent heuristic score from 0 to 100.

    Components:
    - Base risk classification
    - ML anomaly signal
    - Evidence severity
    - Correlated pattern bonus

    This is not a probability.
    """

    risk_level = normalise_risk_level(risk_level)

    score = RISK_BASE_SCORES[risk_level]

    reasons = [
        f"Base risk contribution: {score} "
        f"({risk_level})."
    ]

    anomaly_label = normalise_anomaly_label(
        anomaly_label
    )

    if anomaly_label == "ANOMALY":

        score += 15

        reasons.append(
            "Machine-learning anomaly contribution: +15."
        )

    elif anomaly_label == "UNKNOWN":

        reasons.append(
            "ML result unavailable; no anomaly bonus applied."
        )

    evidence_points = 0

    for item in evidence:

        if not isinstance(item, dict):
            continue

        severity = str(
            item.get("severity", "LOW")
        ).upper()

        evidence_points += SEVERITY_WEIGHTS.get(
            severity,
            5,
        )

    # Cap evidence contribution to avoid unlimited stacking.

    evidence_points = min(evidence_points, 40)

    score += evidence_points

    reasons.append(
        f"Evidence contribution: +{evidence_points}."
    )

    pattern_bonus = min(
        len(patterns) * 10,
        20,
    )

    score += pattern_bonus

    if pattern_bonus:
        reasons.append(
            f"Correlated pattern contribution: +{pattern_bonus}."
        )

    score = max(0, min(100, round(score)))

    if score >= 80:
        intelligence_level = "CRITICAL"

    elif score >= 60:
        intelligence_level = "HIGH"

    elif score >= 35:
        intelligence_level = "MEDIUM"

    else:
        intelligence_level = "LOW"

    return {
        "threat_intelligence_score": score,
        "threat_intelligence_level": intelligence_level,
        "threat_score_explanation": reasons,
    }

# ============================================================
# 9. INVESTIGATION PRIORITY
# ============================================================

def assess_threat_severity(
    risk_level,
    evidence_count,
    evidence=None,
):
    """Determine investigation priority."""

    risk_level = normalise_risk_level(risk_level)

    if (
        isinstance(evidence_count, bool)
        or not isinstance(evidence_count, int)
        or evidence_count < 0
    ):
        raise ValueError(
            "evidence_count must be a non-negative integer."
        )

    if evidence is None:
        evidence = []

    if not isinstance(evidence, list):
        raise TypeError("evidence must be a list.")

    if risk_level == "CRITICAL":
        return "URGENT"

    severities = [
        str(item.get("severity", "LOW")).upper()
        for item in evidence
        if isinstance(item, dict)
    ]

    if risk_level == "HIGH" or "HIGH" in severities:
        return "HIGH"

    if risk_level == "MEDIUM":
        return "HIGH" if evidence_count >= 3 else "MEDIUM"

    if evidence_count >= 3:
        return "MEDIUM"

    return "LOW"

# ============================================================
# 10. INVESTIGATE INDIVIDUAL SESSION
# ============================================================

def investigate_session(session):
    """Run the complete threat intelligence investigation."""

    if not isinstance(session, dict):
        raise TypeError("session must be a dictionary.")

    if "risk_level" not in session:
        raise ValueError(
            "Session is missing risk_level."
        )

    risk_level = normalise_risk_level(
        session["risk_level"]
    )

    anomaly_label = normalise_anomaly_label(
        session.get("anomaly_label")
    )

    session_id = session.get(
        "session_id",
        session.get("agent_id", "UNKNOWN_SESSION"),
    )

    if is_missing_identifier(session_id):
        session_id = "UNKNOWN_SESSION"

    # Extract evidence.

    analysis = extract_threat_evidence(session)

    evidence = analysis["evidence"]
    evidence_count = len(evidence)

    # Correlate indicators.

    patterns = correlate_threat_indicators(
        evidence
    )

    # Build behavioural profile.

    profile = build_threat_profile(
        session,
        evidence,
        patterns,
    )

    # Calculate intelligence score.

    intelligence = calculate_threat_intelligence_score(
        risk_level=risk_level,
        anomaly_label=anomaly_label,
        evidence=evidence,
        patterns=patterns,
    )

    # Determine priority.

    priority = assess_threat_severity(
        risk_level=risk_level,
        evidence_count=evidence_count,
        evidence=evidence,
    )

    # Determine investigation state.

    if evidence:

        investigation_status = (
            "SUSPICIOUS_ACTIVITY_DETECTED"
        )

    elif anomaly_label == "ANOMALY":

        investigation_status = (
            "ML_ANOMALY_REQUIRES_REVIEW"
        )

    elif risk_level in {"CRITICAL", "HIGH"}:

        investigation_status = (
            "REQUIRES_MANUAL_REVIEW"
        )

    else:

        investigation_status = (
            "NO_ANOMALY_DETECTED"
        )

    # Generate summary.

    if patterns:

        pattern_names = [
            item["pattern"]
            for item in patterns
        ]

        summary = (
            f"Session {session_id} contains "
            f"{evidence_count} behavioural indicator(s) "
            f"and {len(patterns)} correlated pattern(s). "
            f"Intelligence score: "
            f"{intelligence['threat_intelligence_score']}/100. "
            f"Patterns: {', '.join(pattern_names)}."
        )

    elif evidence:

        summary = (
            f"Session {session_id} contains "
            f"{evidence_count} behavioural indicator(s). "
            f"Risk: {risk_level}. "
            f"Intelligence score: "
            f"{intelligence['threat_intelligence_score']}/100."
        )

    elif anomaly_label == "ANOMALY":

        summary = (
            f"Session {session_id} was identified as an ML anomaly, "
            f"but no configured behavioural rule was triggered. "
            f"Manual review is recommended."
        )

    else:

        summary = (
            f"No configured behavioural threshold was triggered "
            f"for session {session_id}. "
            f"Risk classification: {risk_level}."
        )

    # Recommendations.

    recommendations = list(
        analysis["recommendations"]
    )

    for pattern in patterns:
        recommendations.append(
            pattern["recommendation"]
        )

    if anomaly_label == "ANOMALY" and not evidence:
        recommendations.append(
            "Review the model score, execution history, "
            "timestamps and surrounding context."
        )

    if priority == "URGENT":
        recommendations.append(
            "Prioritise immediate human investigation."
        )

    if not recommendations:
        recommendations.append(
            "Continue monitoring and compare against "
            "the agent's expected behavioural baseline."
        )

    # Return old fields plus new intelligence fields.

    return {
        "session_id": str(session_id),
        "anomaly_label": anomaly_label,
        "risk_level": risk_level,
        "threat_categories": analysis["threat_categories"],
        "investigation_priority": priority,
        "investigation_status": investigation_status,
        "evidence_count": evidence_count,
        "evidence": evidence,
        "investigation_summary": summary,
        "recommended_actions": list(
            dict.fromkeys(recommendations)
        ),
        "investigated_at": datetime.now(
            timezone.utc
        ).astimezone().isoformat(),

        # New Threat Intelligence Engine fields.
        "threat_patterns": patterns,
        "behavioural_threat_profile": profile,
        "threat_intelligence_score": intelligence[
            "threat_intelligence_score"
        ],
        "threat_intelligence_level": intelligence[
            "threat_intelligence_level"
        ],
        "threat_score_explanation": intelligence[
            "threat_score_explanation"
        ],
    }

# ============================================================
# 11. BATCH INVESTIGATION
# ============================================================

def investigate_sessions(data):
    """Investigate a DataFrame of classified sessions."""

    if not isinstance(data, pd.DataFrame):
        raise TypeError(
            "data must be a pandas DataFrame."
        )

    if data.empty:
        return pd.DataFrame()

    if "risk_level" not in data.columns:
        raise ValueError(
            "Missing required column: risk_level."
        )

    results = []

    for index, row in data.iterrows():

        session = row.to_dict()

        session_id = session.get("session_id")

        if (
            is_missing_identifier(session_id)
            or str(session_id).strip() == ""
        ):
            session["session_id"] = str(index)

        results.append(
            investigate_session(session)
        )

    return pd.DataFrame(results)

# ============================================================
# 12. JSON SERIALISATION
# ============================================================

def json_serializer(value):
    """Convert common Pandas/NumPy values to JSON-safe values."""

    if hasattr(value, "item"):
        return value.item()

    if isinstance(value, (datetime, pd.Timestamp)):
        return value.isoformat()

    if isinstance(value, Path):
        return str(value)

    raise TypeError(
        f"Object of type {type(value).__name__} "
        f"is not JSON serialisable."
    )

# ============================================================
# 13. EXPORT INVESTIGATION REPORT
# ============================================================

def export_investigation_report(
    investigation_results,
    output_path="data/processed/threat_investigation_report.csv",
):
    """Export investigation and intelligence fields to CSV."""

    if not isinstance(
        investigation_results,
        pd.DataFrame,
    ):
        raise TypeError(
            "investigation_results must be a DataFrame."
        )

    output_file = Path(output_path)

    output_file.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    export_data = investigation_results.copy()

    nested_columns = [
        "evidence",
        "threat_categories",
        "recommended_actions",
        "threat_patterns",
        "behavioural_threat_profile",
        "threat_score_explanation",
    ]

    for column in nested_columns:

        if column not in export_data.columns:
            continue

        export_data[column] = export_data[column].apply(
            lambda value: json.dumps(
                value,
                ensure_ascii=False,
                default=json_serializer,
            )
            if isinstance(value, (list, dict))
            else value
        )

    export_data.to_csv(
        output_file,
        index=False,
    )

    return str(output_file)

# ============================================================
# 14. MODULE TEST
# ============================================================

if __name__ == "__main__":

    sample_session = {
        "session_id": "TEST_AGENT_001",
        "risk_level": "CRITICAL",
        "anomaly_label": "ANOMALY",
        "tool_use_count": 490,
        "action_count": 495,
        "instruction_count": 120,
        "repeated_action_ratio": 0.95,
        "action_interval_std": 5,
        "action_rate": 4.95,
        "unique_tools": 3,
        "mean_instruction_delay": 5,
    }

    result = investigate_session(
        sample_session
    )

    print("\nAGENTTRACE THREAT INTELLIGENCE ENGINE")
    print("=" * 50)

    print("Session:", result["session_id"])
    print("Risk:", result["risk_level"])
    print("Priority:", result["investigation_priority"])

    print(
        "Threat intelligence score:",
        result["threat_intelligence_score"],
    )

    print(
        "Intelligence level:",
        result["threat_intelligence_level"],
    )

    print(
        "Behavioural profile:",
        result["behavioural_threat_profile"],
    )

    print("\nCorrelated patterns:")

    for pattern in result["threat_patterns"]:
        print("-", pattern["pattern"])

    print("\nEvidence indicators:", result["evidence_count"])

    print("\nInvestigation summary:")
    print(result["investigation_summary"])