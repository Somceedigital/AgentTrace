
"""
AgentTrace - Advanced Security Recommendation Engine

Converts classified behavioural risks and feature alerts
into actionable, prioritised security recommendations.

Features:
- Risk-based security recommendations
- Feature-specific recommendations
- Risk-level normalisation
- Duplicate recommendation prevention
- Batch recommendation processing
"""

# =====================================================
# 1. SECURITY RECOMMENDATION CONFIGURATION
# =====================================================

RISK_RECOMMENDATIONS = {

    "CRITICAL": {
        "priority": "URGENT",
        "actions": [
            "Immediately investigate the suspicious agent session.",
            "Temporarily restrict suspicious tool access.",
            "Review agent activity and execution history.",
            "Escalate the incident to the security team."
        ]
    },

    "HIGH": {
        "priority": "HIGH",
        "actions": [
            "Investigate unusual agent behaviour.",
            "Review tool permissions and access patterns.",
            "Inspect repeated or suspicious agent actions.",
            "Increase monitoring of the affected session."
        ]
    },

    "MODERATE": {
        "priority": "MEDIUM",
        "actions": [
            "Monitor the agent session closely.",
            "Review unusual behavioural indicators.",
            "Validate suspicious activity against expected behaviour."
        ]
    },

    "LOW": {
        "priority": "LOW",
        "actions": [
            "Continue routine agent monitoring.",
            "Maintain normal security controls."
        ]
    }
}

# =====================================================
# 2. RISK LEVEL NORMALISATION
# =====================================================

RISK_LEVEL_ALIASES = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MODERATE",
    "MODERATE": "MODERATE",
    "LOW": "LOW"
}

def normalize_risk_level(risk_level):

    """
    Standardise risk classifications before processing.
    """

    if not isinstance(risk_level, str):

        raise TypeError(
            "risk_level must be a string."
        )

    risk_level = risk_level.strip().upper()

    normalized = RISK_LEVEL_ALIASES.get(risk_level)

    if normalized is None:

        raise ValueError(
            f"Unsupported risk level: {risk_level}"
        )

    return normalized

# =====================================================
# 3. FEATURE-BASED RECOMMENDATIONS
# =====================================================

FEATURE_RECOMMENDATIONS = {

    "high_instruction_volume":
        "Investigate excessive instruction volume and inspect incoming prompts.",

    "low_action_count":
        "Review agent execution efficiency and investigate unusually low action activity.",

    "limited_tool_diversity":
        "Review tool usage patterns and verify whether restricted tool access is expected.",

    "fast_instruction_processing":
        "Inspect instruction processing speed for possible automated or abnormal execution.",

    "irregular_action_timing":
        "Investigate unusual action timing and execution patterns.",

    "repeated_actions":
        "Inspect repeated agent actions for possible loops or unintended behaviour.",

    "high_tool_usage":
        "Review tool invocation frequency and verify that tool usage is authorised."

}

# =====================================================
# 4. FEATURE ALERT DETECTION RULES
# =====================================================

FEATURE_ALERT_RULES = {

    "high_instruction_volume": [
        "instruction volume",
        "excessive instruction",
        "high instruction"
    ],

    "low_action_count": [
        "low number of agent actions",
        "very low action",
        "low action count",
        "limited action activity"
    ],

    "limited_tool_diversity": [
        "tool diversity",
        "limited tools",
        "limited tool"
    ],

    "fast_instruction_processing": [
        "instruction processing",
        "instruction delay",
        "processing speed"
    ],

    "irregular_action_timing": [
        "action timing",
        "irregular timing",
        "action interval",
        "irregular action"
    ],

    "repeated_actions": [
        "repeated",
        "excessive repetition",
        "repetitive action",
        "repeated agent"
    ],

    "high_tool_usage": [
        "high tool usage",
        "excessive tool usage",
        "tool invocation frequency"
    ]

}

# =====================================================
# 5. DETECT FEATURE-SPECIFIC RECOMMENDATIONS
# =====================================================

def generate_feature_recommendations(feature_alerts=None):

    """
    Convert behavioural alerts into actionable
    feature-specific security recommendations.
    """

    if feature_alerts is None:

        feature_alerts = []

    if not isinstance(feature_alerts, (list, tuple)):

        raise TypeError(
            "feature_alerts must be a list or tuple."
        )

    detected_recommendations = []

    for alert in feature_alerts:

        alert_text = str(alert).strip().lower()

        if not alert_text:
            continue

        for feature, keywords in FEATURE_ALERT_RULES.items():

            if any(
                keyword in alert_text
                for keyword in keywords
            ):

                detected_recommendations.append(
                    FEATURE_RECOMMENDATIONS[feature]
                )

    return list(
        dict.fromkeys(detected_recommendations)
    )

# =====================================================
# 6. GENERATE SECURITY RECOMMENDATIONS
# =====================================================

def generate_recommendations(
    risk_level,
    feature_alerts=None
):

    """
    Generate structured security recommendations
    using risk severity and behavioural indicators.

    Returns:
        risk_level
        priority
        recommendations
        feature_recommendations
    """

    # Standardise risk classification.

    risk_level = normalize_risk_level(risk_level)

    if feature_alerts is None:

        feature_alerts = []

    if not isinstance(feature_alerts, (list, tuple)):

        raise TypeError(
            "feature_alerts must be a list or tuple."
        )

    # ---------------------------------------------
    # Base risk recommendations
    # ---------------------------------------------

    risk_config = RISK_RECOMMENDATIONS[risk_level]

    recommendations = list(
        risk_config["actions"]
    )

    # ---------------------------------------------
    # Feature-specific recommendations
    # ---------------------------------------------

    feature_recommendations = (
        generate_feature_recommendations(
            feature_alerts
        )
    )

    # ---------------------------------------------
    # Combine and remove duplicates
    # ---------------------------------------------

    recommendations.extend(
        feature_recommendations
    )

    recommendations = list(
        dict.fromkeys(recommendations)
    )

    # ---------------------------------------------
    # Structured output
    # ---------------------------------------------

    return {

        "risk_level": risk_level,

        "priority": risk_config["priority"],

        "recommendations": recommendations,

        "feature_recommendations": feature_recommendations

    }

# =====================================================
# 7. BATCH SECURITY RECOMMENDATIONS
# =====================================================

def generate_batch_recommendations(data):

    """
    Generate security recommendations for multiple
    classified agent sessions.

    Required columns:
        risk_level
        feature_alerts
    """

    import pandas as pd
    import ast
    import json

    if not isinstance(data, pd.DataFrame):

        raise TypeError(
            "data must be a pandas DataFrame."
        )

    required_columns = [
        "risk_level",
        "feature_alerts"
    ]

    missing = [
        column
        for column in required_columns
        if column not in data.columns
    ]

    if missing:

        raise ValueError(
            f"Missing required columns: {missing}"
        )

    results = data.copy()

    def parse_alerts(alerts):

        """
        Support lists and string representations
        of feature alerts stored in CSV files.
        """

        if isinstance(alerts, (list, tuple)):

            return list(alerts)

        if alerts is None:

            return []

        try:

            if pd.isna(alerts):

                return []

        except (TypeError, ValueError):

            pass

        if isinstance(alerts, str):

            try:

                parsed = ast.literal_eval(alerts)

                if isinstance(parsed, (list, tuple)):

                    return list(parsed)

            except (ValueError, SyntaxError):

                try:

                    parsed = json.loads(alerts)

                    if isinstance(parsed, list):

                        return parsed

                except (ValueError, TypeError):

                    pass

            return [
                item.strip()
                for item in alerts.replace(
                    "|", ";"
                ).split(";")
                if item.strip()
            ]

        return []

    # Generate recommendations for every session.

    recommendations = results.apply(

        lambda row: generate_recommendations(
            row["risk_level"],
            parse_alerts(row["feature_alerts"])
        ),

        axis=1

    )

    # Store structured outputs.

    results["security_priority"] = [
        item["priority"]
        for item in recommendations
    ]

    results["security_recommendations"] = [
        item["recommendations"]
        for item in recommendations
    ]

    results["feature_recommendations"] = [
        item["feature_recommendations"]
        for item in recommendations
    ]

    return results