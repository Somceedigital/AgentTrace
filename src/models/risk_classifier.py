
"""
AgentTrace - Advanced Risk Severity Classification

Converts anomaly detection outputs into actionable
security risk levels.

Provides:
- Normalised risk scoring
- Risk severity classification
- Feature-based security alerts
- Recommended security actions
- Batch session classification
"""

import math
import pandas as pd

# =====================================================
# 1. CONFIGURATION
# =====================================================

RISK_THRESHOLDS = {
    "CRITICAL": 0.20,
    "HIGH": 0.10,
    "LOW": 0.05
}

FEATURE_THRESHOLDS = {
    "instruction_count": 40,
    "action_count": 10,
    "high_action_count": 100,
    "unique_tools": 1,
    "mean_instruction_delay": 1,
    "action_regularity": 0.1,
    "repeated_action_ratio": 0.8,
    "high_tool_use_count": 100
}

# =====================================================
# 2. SAFE NUMERIC CONVERSION
# =====================================================

def safe_float(value):
    """
    Safely convert values into finite numeric values.
    Returns None for missing or invalid values.
    """

    try:
        if pd.isna(value):
            return None

        value = float(value)

        if not math.isfinite(value):
            return None

        return value

    except (TypeError, ValueError, OverflowError):
        return None

# =====================================================
# 3. FEATURE-BASED SECURITY ALERTS
# =====================================================

def generate_feature_alerts(session_data):

    """
    Identify unusual behavioural indicators
    from individual agent session features.
    """

    alerts = []

    if session_data is None:
        return alerts

    if not isinstance(session_data, (dict, pd.Series)):
        raise TypeError(
            "session_data must be a dictionary or pandas Series."
        )

    # Extract behavioural features.

    instruction_count = safe_float(
        session_data.get("instruction_count")
    )

    action_count = safe_float(
        session_data.get("action_count")
    )

    unique_tools = safe_float(
        session_data.get("unique_tools")
    )

    instruction_delay = safe_float(
        session_data.get("mean_instruction_delay")
    )

    action_regularity = safe_float(
        session_data.get("action_regularity")
    )

    repeated_action_ratio = safe_float(
        session_data.get("repeated_action_ratio")
    )

    tool_use_count = safe_float(
        session_data.get("tool_use_count")
    )

    # ---------------------------------------------
    # A. Instruction volume
    # ---------------------------------------------

    if (
        instruction_count is not None
        and instruction_count > FEATURE_THRESHOLDS["instruction_count"]
    ):

        alerts.append(
            "Unusually high instruction volume."
        )

    # ---------------------------------------------
    # B. Very low agent action activity
    # ---------------------------------------------

    if (
        action_count is not None
        and action_count < FEATURE_THRESHOLDS["action_count"]
    ):

        alerts.append(
            "Very low number of agent actions."
        )

    # ---------------------------------------------
    # C. Excessively high action volume
    # ---------------------------------------------

    if (
        action_count is not None
        and action_count > FEATURE_THRESHOLDS["high_action_count"]
    ):

        alerts.append(
            "Excessively high agent action volume."
        )

    # ---------------------------------------------
    # D. Tool diversity
    # ---------------------------------------------

    if (
        unique_tools is not None
        and unique_tools <= FEATURE_THRESHOLDS["unique_tools"]
    ):

        alerts.append(
            "Limited tool diversity."
        )

    # ---------------------------------------------
    # E. Instruction processing speed
    # ---------------------------------------------

    if (
        instruction_delay is not None
        and instruction_delay < FEATURE_THRESHOLDS["mean_instruction_delay"]
    ):

        alerts.append(
            "Unusually fast instruction processing."
        )

    # ---------------------------------------------
    # F. Action timing consistency
    # ---------------------------------------------

    if (
        action_regularity is not None
        and action_regularity < FEATURE_THRESHOLDS["action_regularity"]
    ):

        alerts.append(
            "Highly irregular action timing."
        )

    # ---------------------------------------------
    # G. Repeated action detection
    # ---------------------------------------------

    if (
        repeated_action_ratio is not None
        and repeated_action_ratio >= FEATURE_THRESHOLDS["repeated_action_ratio"]
    ):

        alerts.append(
            "Excessive repeated agent actions."
        )

    # ---------------------------------------------
    # H. Excessive tool usage
    # ---------------------------------------------

    if (
        tool_use_count is not None
        and tool_use_count > FEATURE_THRESHOLDS["high_tool_use_count"]
    ):

        alerts.append(
            "Unusually high tool usage."
        )

    return alerts

# =====================================================
# 3B. FEATURE-BASED RISK ESCALATION
# =====================================================

def classify_feature_severity(session_data):
    """
    Determine risk severity from behavioural features.

    This acts as a rule-based safety layer alongside
    the machine-learning anomaly classifier.
    """

    if session_data is None:
        return "LOW"

    tool_use_count = safe_float(
        session_data.get("tool_use_count")
    )

    action_count = safe_float(
        session_data.get("action_count")
    )

    repeated_action_ratio = safe_float(
        session_data.get("repeated_action_ratio")
    )

    instruction_count = safe_float(
        session_data.get("instruction_count")
    )

    # -------------------------------------------------
    # CRITICAL: Multiple severe indicators together
    # -------------------------------------------------

    if (
        tool_use_count is not None
        and tool_use_count > 150
        and action_count is not None
        and action_count > 150
        and repeated_action_ratio is not None
        and repeated_action_ratio >= 0.90
    ):
        return "CRITICAL"

    # -------------------------------------------------
    # HIGH: One or more significant indicators
    # -------------------------------------------------

    if (
        tool_use_count is not None
        and tool_use_count > 100
    ):
        return "HIGH"

    if (
        action_count is not None
        and action_count > 100
    ):
        return "HIGH"

    if (
        repeated_action_ratio is not None
        and repeated_action_ratio >= 0.80
    ):
        return "HIGH"

    if (
        instruction_count is not None
        and instruction_count > 40
    ):
        return "HIGH"

    # -------------------------------------------------
    # MODERATE: Feature alerts exist, but no high rule
    # -------------------------------------------------

    feature_alerts = generate_feature_alerts(
        session_data
    )

    if feature_alerts:
        return "MODERATE"

    return "LOW"

# =====================================================
# 4. RISK CLASSIFICATION
# =====================================================

def classify_risk(
    anomaly_score,
    anomaly_label,
    session_data=None
):

    """
    Classify agent behavioural risk.

    Assumption:
    Higher anomaly scores indicate more unusual behaviour.

    Scores are expected to be normalised between 0 and 1.
    They are not calibrated probabilities.
    """

    score = safe_float(anomaly_score)

    if score is None:
        raise ValueError(
            "Anomaly score must be a finite numeric value."
        )

    # Normalise score to the 0-1 range.

    score = max(0.0, min(score, 1.0))

    # Convert to percentage-style score.

    risk_score = round(score * 100, 2)

    # Normalise prediction label.

    label = str(anomaly_label).strip().lower()

    # ---------------------------------------------
    # Risk severity classification
    # ---------------------------------------------

    if label not in ["anomaly", "normal"]:

        level = "MODERATE"

        reason = (
            "Prediction label is unrecognised. "
            "Manual validation is required."
        )

        action = (
            "Validate the anomaly prediction and "
            "investigate the session if necessary."
        )

    elif (
        label == "anomaly"
        and score >= RISK_THRESHOLDS["CRITICAL"]
    ):

        level = "CRITICAL"

        reason = (
            "Extremely unusual agent behaviour detected."
        )

        action = (
            "Urgent security investigation required. "
            "Review agent activity and consider "
            "temporarily restricting suspicious tool access."
        )

    elif (
        label == "anomaly"
        and score >= RISK_THRESHOLDS["HIGH"]
    ):

        level = "HIGH"

        reason = (
            "Significant behavioural anomaly detected."
        )

        action = (
            "Investigate this agent session and "
            "review unusual behavioural patterns."
        )

    elif label == "anomaly":

        level = "MODERATE"

        reason = (
            "Moderate behavioural deviation detected."
        )

        action = (
            "Monitor the agent session closely "
            "and review its behavioural indicators."
        )

    elif score < RISK_THRESHOLDS["LOW"]:

        level = "LOW"

        reason = (
            "No significant behavioural anomaly detected."
        )

        action = (
            "Continue routine agent monitoring."
        )

    else:

        level = "MODERATE"

        reason = (
            "Anomaly score indicates potential deviation "
            "despite a normal prediction."
        )

        action = (
            "Validate prediction and review behavioural evidence."
        )

    # =================================================
    # 5. FEATURE-BASED EXPLANATIONS AND ESCALATION
    # =================================================

    feature_alerts = generate_feature_alerts(
        session_data
    )

    feature_level = classify_feature_severity(
        session_data
    )

    severity_rank = {
        "LOW": 1,
        "MODERATE": 2,
        "HIGH": 3,
        "CRITICAL": 4
    }

    original_level = level

    # Escalate only when behavioural evidence indicates
    # a higher severity than the initial classification.

    if (
        feature_level in severity_rank
        and level in severity_rank
        and severity_rank[feature_level] > severity_rank[level]
    ):

        level = feature_level

        reason += (
            f" Risk level escalated from {original_level} "
            f"to {level} based on behavioural evidence."
        )

    if feature_alerts:

        reason += (
            " Behavioural indicators: "
            + "; ".join(feature_alerts)
        )

    # =================================================
    # 6. RETURN CLASSIFICATION
    # =================================================

    return {

        "risk_level": level,

        "risk_score": risk_score,

        "risk_reason": reason,

        "recommended_action": action,

        "feature_alerts": feature_alerts

    }

# =====================================================
# 7. BATCH SESSION CLASSIFICATION
# =====================================================

def classify_sessions(data):

    """
    Classify multiple agent sessions.

    Required columns:
    - anomaly_score
    - anomaly_label

    Returns the original DataFrame with
    additional risk classification columns.
    """

    if not isinstance(data, pd.DataFrame):

        raise TypeError(
            "data must be a pandas DataFrame."
        )

    results = data.copy()

    required_columns = [
        "anomaly_score",
        "anomaly_label"
    ]

    # Validate required columns.

    missing = [
        column
        for column in required_columns
        if column not in results.columns
    ]

    if missing:

        raise ValueError(
            f"Missing required columns: {missing}"
        )

    # Remove previous classification outputs.

    output_columns = [
        "risk_level",
        "risk_score",
        "risk_reason",
        "recommended_action",
        "feature_alerts"
    ]

    results = results.drop(
        columns=output_columns,
        errors="ignore"
    )

    # Handle empty datasets.

    if results.empty:

        for column in output_columns:

            results[column] = pd.Series(
                index=results.index,
                dtype="object"
            )

        return results

    # Generate classifications.

    classifications = results.apply(

        lambda row: classify_risk(

            row["anomaly_score"],

            row["anomaly_label"],

            row.to_dict()

        ),

        axis=1

    )

    # Convert classification results into DataFrame.

    classification_df = pd.DataFrame(
        classifications.tolist(),
        index=results.index
    )

    # Combine original data and classifications.

    return pd.concat(
        [results, classification_df],
        axis=1
    )