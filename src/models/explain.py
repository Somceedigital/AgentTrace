
"""
AgentTrace - Advanced Agent Behaviour Explanation Engine

Provides statistically grounded explanations of unusual
AI agent behaviour, identifies deviations from reference
sessions, assigns finding severity, and recommends
appropriate security investigation actions.
"""

import numpy as np
import pandas as pd

# =====================================================
# 1. CONFIGURATION
# =====================================================

LOWER_QUANTILE = 0.05
UPPER_QUANTILE = 0.95
MIN_REFERENCE_SESSIONS = 5
IQR_MULTIPLIER = 1.5

# =====================================================
# 2. BEHAVIOURAL FEATURE DEFINITIONS
# =====================================================

FEATURE_EXPLANATIONS = {
    "total_events": "Number of agent events.",
    "instruction_count": "Number of instructions processed.",
    "action_count": "Number of agent actions.",
    "mean_action_interval": "Average time between agent actions.",
    "action_interval_std": "Variation in action timing.",
    "action_regularity": "Consistency in action patterns.",
    "mean_instruction_delay": "Average instruction processing delay.",
    "action_rate": "Frequency of agent actions.",
    "tool_use_count": "Number of tool executions.",
    "unique_tools": "Diversity of tools used by the agent.",
    "repeated_action_ratio": "Proportion of repeated actions."
}

# =====================================================
# 3. SECURITY RECOMMENDATIONS
# =====================================================

FEATURE_RECOMMENDATIONS = {

    "total_events": [
        "Review the agent's event execution logs.",
        "Investigate unusually high or low activity volumes."
    ],

    "instruction_count": [
        "Inspect instruction processing records.",
        "Verify that instructions are being processed correctly."
    ],

    "action_count": [
        "Investigate unusual action execution frequency.",
        "Check for unintended automation loops."
    ],

    "mean_action_interval": [
        "Inspect action execution timing.",
        "Investigate unusually rapid or delayed actions."
    ],

    "action_interval_std": [
        "Review execution timing consistency.",
        "Investigate irregular action scheduling."
    ],

    "action_regularity": [
        "Inspect behavioural consistency.",
        "Check for unexpected changes in execution patterns."
    ],

    "mean_instruction_delay": [
        "Review instruction processing delays.",
        "Investigate unexpected execution bottlenecks."
    ],

    "action_rate": [
        "Monitor the agent's action frequency.",
        "Investigate excessive or unusually low activity."
    ],

    "tool_use_count": [
        "Audit tool execution logs.",
        "Verify that tool usage is within expected limits."
    ],

    "unique_tools": [
        "Review the agent's tool access permissions.",
        "Investigate unexpected changes in tool diversity."
    ],

    "repeated_action_ratio": [
        "Inspect repeated actions for possible automation loops.",
        "Investigate unintended repetitive behaviour."
    ]
}

# =====================================================
# 4. STATISTICAL BASELINE
# =====================================================

def calculate_baseline(values):

    """
    Calculate robust behavioural reference thresholds
    using IQR, with a fallback scale for zero-IQR data.
    """

    values = pd.to_numeric(
        pd.Series(values),
        errors="coerce"
    ).dropna()

    values = values[np.isfinite(values)]

    if values.empty:
        raise ValueError(
            "Cannot calculate a baseline from empty or invalid values."
        )

    median = values.median()

    q1 = values.quantile(0.25)
    q3 = values.quantile(0.75)

    q05 = values.quantile(LOWER_QUANTILE)
    q95 = values.quantile(UPPER_QUANTILE)

    iqr = q3 - q1

    if iqr > 0:

        lower_limit = q1 - (
            IQR_MULTIPLIER * iqr
        )

        upper_limit = q3 + (
            IQR_MULTIPLIER * iqr
        )

        scale = iqr

    else:

        lower_limit = q05
        upper_limit = q95

        # Prevent zero division while preserving
        # sensitivity for small-scale behavioural features.

        scale = max(
            q95 - q05,
            abs(median) * 0.1,
            1e-6
        )

    return {
        "median": float(median),
        "iqr": float(iqr),
        "scale": float(scale),
        "lower_limit": float(lower_limit),
        "upper_limit": float(upper_limit)
    }

# =====================================================
# 5. DEVIATION SEVERITY
# =====================================================

def classify_severity(value, baseline):

    """
    Classify behavioural deviation using a robust
    statistical scale, including zero-IQR situations.
    """

    if not np.isfinite(value):
        return "UNKNOWN"

    if value > baseline["upper_limit"]:

        deviation = value - baseline["upper_limit"]

    elif value < baseline["lower_limit"]:

        deviation = baseline["lower_limit"] - value

    else:

        return "NORMAL"

    scale = max(
        float(baseline["scale"]),
        1e-6
    )

    deviation_ratio = deviation / scale

    if deviation_ratio >= 3:

        return "CRITICAL"

    elif deviation_ratio >= 2:

        return "HIGH"

    return "MEDIUM"

# =====================================================
# 6. GENERATE BEHAVIOURAL FINDINGS
# =====================================================

def explain_behaviour(session, reference_data):

    """
    Identify unusual behavioural features by comparing
    a session against historical reference sessions.

    Returns structured findings containing:

    - Feature name
    - Observed value
    - Behavioural direction
    - Severity
    - Statistical baseline
    - Deviation percentage
    - Explanation
    - Security recommendations
    """

    explanations = []
    compared_features = 0

    if not isinstance(session, pd.Series):
        raise TypeError(
            "session must be a pandas Series."
        )

    if not isinstance(reference_data, pd.DataFrame):
        raise TypeError(
            "reference_data must be a pandas DataFrame."
        )

    # -------------------------------------------------
    # Handle empty reference data
    # -------------------------------------------------

    if reference_data.empty:

        return [{
            "feature": "general",
            "observed_value": None,
            "behaviour": "REVIEW",
            "severity": "UNKNOWN",
            "baseline_median": None,
            "deviation_pct": None,
            "explanation": (
                "No reference sessions are available "
                "for behavioural comparison."
            ),
            "recommendations": [
                "Collect additional reference sessions.",
                "Review the anomalous session manually."
            ]
        }]

    reference = reference_data.copy()

    # -------------------------------------------------
    # Exclude suspicious sessions from the baseline
    # -------------------------------------------------

    if "anomaly_label" in reference.columns:

        labels = (
            reference["anomaly_label"]
            .astype(str)
            .str.strip()
            .str.upper()
        )

        reference = reference.loc[
            labels == "NORMAL"
        ].copy()

    # -------------------------------------------------
    # Exclude the current session from its reference
    # population BEFORE checking minimum population size.
    # -------------------------------------------------

    if (
        getattr(session, "name", None) is not None
        and session.name in reference.index
    ):

        reference = reference.loc[
            reference.index != session.name
        ].copy()

    # -------------------------------------------------
    # Validate the remaining reference population
    # -------------------------------------------------

    if len(reference) < MIN_REFERENCE_SESSIONS:

        return [{
            "feature": "general",
            "observed_value": None,
            "behaviour": "REVIEW",
            "severity": "UNKNOWN",
            "baseline_median": None,
            "deviation_pct": None,
            "explanation": (
                f"Insufficient normal reference sessions. "
                f"Available: {len(reference)}. "
                f"Required: {MIN_REFERENCE_SESSIONS}. "
                "A reliable statistical comparison cannot "
                "currently be established."
            ),
            "recommendations": [
                "Collect additional normal behavioural sessions.",
                "Do not interpret unavailable baselines as normal behaviour.",
                "Review the suspicious session manually."
            ]
        }]

    # =================================================
    # Examine individual behavioural features
    # =================================================

    for feature, description in FEATURE_EXPLANATIONS.items():

        if feature not in session.index:
            continue

        if feature not in reference.columns:
            continue

        # Convert reference values to numeric
        # and remove missing or infinite values.

        values = pd.to_numeric(
            reference[feature],
            errors="coerce"
        ).dropna()

        values = values[np.isfinite(values)]

        # Extract the current session's observed value.

        observed = pd.to_numeric(
            pd.Series([session[feature]]),
            errors="coerce"
        ).iloc[0]

        if pd.isna(observed) or not np.isfinite(observed):
            continue

        # Require sufficient valid observations
        # for each individual behavioural feature.

        if len(values) < MIN_REFERENCE_SESSIONS:
            continue

        # A valid statistical comparison can now be made.

        compared_features += 1

        baseline = calculate_baseline(values)

        # ---------------------------------------------
        # Determine behavioural deviation
        # ---------------------------------------------

        if observed > baseline["upper_limit"]:

            behaviour = "HIGH"

        elif observed < baseline["lower_limit"]:

            behaviour = "LOW"

        else:

            continue

        # ---------------------------------------------
        # Calculate percentage deviation from baseline
        # ---------------------------------------------

        median = baseline["median"]

        if median != 0:

            deviation_pct = (
                (float(observed) - median)
                / abs(median)
            ) * 100

        else:

            deviation_pct = None

        # ---------------------------------------------
        # Assign finding severity
        # ---------------------------------------------

        severity = classify_severity(
            float(observed),
            baseline
        )

        # ---------------------------------------------
        # Build human-readable explanation
        # ---------------------------------------------

        direction = (
            "higher"
            if behaviour == "HIGH"
            else "lower"
        )

        explanation = (
            f"{description} "
            f"Observed value: {observed:.4f}. "
            f"Reference median: {median:.4f}. "
            f"The observed value is unusually {direction} "
            f"than the reference behavioural baseline. "
            f"Finding severity: {severity}."
        )

        explanations.append({

            "feature": feature,

            "observed_value": round(
                float(observed), 4
            ),

            "behaviour": behaviour,

            "severity": severity,

            "baseline_median": round(
                median, 4
            ),

            "lower_threshold": round(
                baseline["lower_limit"], 4
            ),

            "upper_threshold": round(
                baseline["upper_limit"], 4
            ),

            "deviation_pct": (
                round(deviation_pct, 2)
                if deviation_pct is not None
                else None
            ),

            "explanation": explanation,

            "recommendations": (
                FEATURE_RECOMMENDATIONS.get(
                    feature,
                    ["Investigate the behavioural deviation."]
                )
            )
        })

    # =================================================
    # 7. HANDLE UNEXPLAINED ANOMALIES
    # =================================================

    if not explanations:

        if compared_features == 0:

            fallback_explanation = (
                "The session was flagged as anomalous, "
                "but insufficient valid behavioural features "
                "were available for statistical comparison."
            )

            fallback_recommendations = [
                "Check missing behavioural measurements.",
                "Collect additional normal reference sessions.",
                "Review the suspicious session manually."
            ]

        else:

            fallback_explanation = (
                "The session was flagged as anomalous, "
                "but no individual behavioural feature "
                "exceeded its statistical reference thresholds. "
                "Further investigation is recommended."
            )

            fallback_recommendations = [
                "Review the complete agent execution history.",
                "Inspect the anomaly detection score.",
                "Investigate potential multi-feature anomalies.",
                "Collect additional behavioural evidence."
            ]

        explanations.append({

            "feature": "general",

            "observed_value": None,

            "behaviour": "REVIEW",

            "severity": "UNKNOWN",

            "baseline_median": None,

            "deviation_pct": None,

            "explanation": fallback_explanation,

            "recommendations": fallback_recommendations

        })

    # =================================================
    # 8. FEATURE PRIORITISATION ENGINE
    # =================================================

    priority_mapping = {
        "CRITICAL": 4,
        "HIGH": 3,
        "MEDIUM": 2,
        "NORMAL": 1,
        "UNKNOWN": 0
    }

    priority_labels = {
        "CRITICAL": "P1",
        "HIGH": "P2",
        "MEDIUM": "P3",
        "NORMAL": "P4",
        "UNKNOWN": "REVIEW"
    }

    for finding in explanations:

        severity = finding.get(
            "severity",
            "UNKNOWN"
        )

        finding["priority_score"] = priority_mapping.get(
            severity, 0
        )

        finding["priority"] = priority_labels.get(
            severity, "REVIEW"
        )

    # -------------------------------------------------
    # Rank findings from highest to lowest priority
    # -------------------------------------------------

    explanations.sort(
        key=lambda finding: (
            finding["priority_score"],
            abs(finding.get("deviation_pct") or 0)
        ),
        reverse=True
    )

    return explanations