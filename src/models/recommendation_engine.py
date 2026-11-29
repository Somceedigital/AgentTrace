
"""
AgentTrace - Context-Aware Security Recommendation Engine

Converts behavioural findings into prioritised,
actionable security investigation recommendations.
"""

# =====================================================
# 1. CONFIGURATION
# =====================================================

SEVERITY_PRIORITY = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "NORMAL": 1,
    "UNKNOWN": 0
}

RISK_PRIORITY = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "UNKNOWN": 0
}

PRIORITY_LABELS = {
    "CRITICAL": "P1",
    "HIGH": "P2",
    "MEDIUM": "P3",
    "LOW": "P4",
    "NORMAL": "P4",
    "UNKNOWN": "REVIEW"
}

PRIORITY_ORDER = {
    "P1": 1,
    "P2": 2,
    "P3": 3,
    "P4": 4,
    "REVIEW": 5
}

# =====================================================
# 2. FEATURE-SPECIFIC SECURITY ACTIONS
# =====================================================

SECURITY_ACTIONS = {

    "tool_use_count": {
        "category": "TOOL SECURITY",
        "action": (
            "Audit tool execution logs and verify "
            "that tool permissions follow least privilege."
        )
    },

    "unique_tools": {
        "category": "TOOL SECURITY",
        "action": (
            "Investigate unexpected tool access and "
            "verify the agent's authorised tool inventory."
        )
    },

    "action_rate": {
        "category": "EXECUTION MONITORING",
        "action": (
            "Inspect action execution frequency and "
            "investigate unusually rapid agent activity."
        )
    },

    "action_count": {
        "category": "EXECUTION MONITORING",
        "action": (
            "Review action execution logs for excessive "
            "activity or unintended automation loops."
        )
    },

    "repeated_action_ratio": {
        "category": "BEHAVIOURAL MONITORING",
        "action": (
            "Investigate repeated action sequences for "
            "possible automation loops or unintended repetition."
        )
    },

    "total_events": {
        "category": "EVENT MONITORING",
        "action": (
            "Inspect the event execution history and "
            "investigate unusual activity volumes."
        )
    },

    "instruction_count": {
        "category": "INSTRUCTION SECURITY",
        "action": (
            "Review instruction processing records and "
            "investigate unusual instruction patterns."
        )
    },

    "mean_instruction_delay": {
        "category": "PERFORMANCE MONITORING",
        "action": (
            "Investigate unusual instruction processing "
            "delays and review execution bottlenecks."
        )
    },

    "mean_action_interval": {
        "category": "EXECUTION TIMING",
        "action": (
            "Review the time between consecutive actions "
            "and investigate unusual execution timing."
        )
    },

    "action_interval_std": {
        "category": "EXECUTION TIMING",
        "action": (
            "Investigate irregular action timing and "
            "unexpected changes in execution patterns."
        )
    },

    "action_regularity": {
        "category": "BEHAVIOURAL MONITORING",
        "action": (
            "Compare action consistency with historical "
            "reference sessions."
        )
    }
}

# =====================================================
# 3. SECURITY PRIORITISATION
# =====================================================

def get_priority(severity):

    """
    Convert finding severity into a numerical priority.
    """

    return SEVERITY_PRIORITY.get(
        str(severity).strip().upper(),
        0
    )

def get_priority_label(severity):

    """
    Convert finding severity into a security priority label.
    """

    return PRIORITY_LABELS.get(
        str(severity).strip().upper(),
        "REVIEW"
    )

# =====================================================
# 4. RISK-BASED ESCALATION
# =====================================================

def generate_risk_escalation(risk_level, anomaly_label):

    """
    Generate additional incident response actions
    based on the overall risk classification.
    """

    if anomaly_label != "ANOMALY":
        return []

    risk_score = RISK_PRIORITY.get(
        risk_level,
        0
    )

    if risk_score >= RISK_PRIORITY["CRITICAL"]:

        return [{
            "category": "INCIDENT RESPONSE",
            "priority": "P1",
            "severity": "CRITICAL",
            "feature": "risk_escalation",
            "action": (
                "Initiate immediate human security review. "
                "Consider temporarily restricting affected "
                "agent capabilities while investigating."
            )
        }]

    elif risk_score >= RISK_PRIORITY["HIGH"]:

        return [{
            "category": "INCIDENT RESPONSE",
            "priority": "P2",
            "severity": "HIGH",
            "feature": "risk_escalation",
            "action": (
                "Escalate the session for priority security "
                "investigation and review its execution history."
            )
        }]

    return []

# =====================================================
# 5. GENERATE CONTEXT-AWARE RECOMMENDATIONS
# =====================================================

def generate_security_recommendations(
    findings,
    risk_level,
    anomaly_label="ANOMALY",
    max_recommendations=8
):

    """
    Generate targeted security recommendations
    from explainable behavioural findings.

    Returns prioritised structured recommendations.

    Each recommendation contains:

    - Category
    - Priority
    - Severity
    - Feature
    - Action
    """

    # -------------------------------------------------
    # Validate input
    # -------------------------------------------------

    if not isinstance(findings, list):

        raise TypeError(
            "findings must be a list of dictionaries."
        )

    if (
        isinstance(max_recommendations, bool)
        or not isinstance(max_recommendations, int)
        or max_recommendations < 0
    ):

        raise ValueError(
            "max_recommendations must be a non-negative integer."
        )

    risk_level = str(
        risk_level
    ).strip().upper()

    anomaly_label = str(
        anomaly_label
    ).strip().upper()

    recommendations = []
    seen_actions = set()

    # -------------------------------------------------
    # A. Analyse individual behavioural findings
    # -------------------------------------------------

    valid_findings = [
        item
        for item in findings
        if isinstance(item, dict)
    ]

    ordered_findings = sorted(
        valid_findings,
        key=lambda item: (
            get_priority(
                item.get("severity", "UNKNOWN")
            ),
            abs(
                float(item.get("deviation_pct") or 0)
                if isinstance(
                    item.get("deviation_pct"),
                    (int, float)
                )
                else 0
            )
        ),
        reverse=True
    )

    for finding in ordered_findings:

        feature = str(
            finding.get("feature", "")
        ).strip().lower()

        severity = str(
            finding.get("severity", "UNKNOWN")
        ).strip().upper()

        # Ignore normal and unclassified findings.

        if severity in ["NORMAL", "UNKNOWN"]:
            continue

        # Retrieve the corresponding security action.

        action_details = SECURITY_ACTIONS.get(
            feature
        )

        if not action_details:
            continue

        action = action_details["action"]

        # Prevent duplicate recommendations.

        action_key = action.strip().casefold()

        if action_key in seen_actions:
            continue

        # Build structured recommendation.

        recommendation = {

            "category": action_details["category"],

            "priority": get_priority_label(severity),

            "severity": severity,

            "feature": feature,

            "action": action

        }

        recommendations.append(recommendation)

        seen_actions.add(action_key)

    # -------------------------------------------------
    # B. Risk-based escalation
    # -------------------------------------------------

    escalation_recommendations = generate_risk_escalation(
        risk_level,
        anomaly_label
    )

    for recommendation in escalation_recommendations:

        action_key = recommendation["action"].strip().casefold()

        if action_key not in seen_actions:

            recommendations.append(recommendation)

            seen_actions.add(action_key)

    # -------------------------------------------------
    # C. Handle missing actionable findings
    # -------------------------------------------------

    if not recommendations:

        if anomaly_label == "ANOMALY":

            recommendations.append({

                "category": "GENERAL MONITORING",

                "priority": "P4",

                "severity": "UNKNOWN",

                "feature": "general",

                "action": (
                    "Continue monitoring agent behaviour "
                    "and collect additional reference evidence."
                )

            })

        else:

            recommendations.append({

                "category": "ROUTINE MONITORING",

                "priority": "P4",

                "severity": "NORMAL",

                "feature": "general",

                "action": (
                    "Continue routine monitoring of agent "
                    "behaviour and execution patterns."
                )

            })

    # -------------------------------------------------
    # D. Sort recommendations by priority
    # -------------------------------------------------

    recommendations.sort(
        key=lambda item: (
            PRIORITY_ORDER.get(
                item["priority"],
                5
            ),
            -get_priority(
                item["severity"]
            )
        )
    )

    # -------------------------------------------------
    # E. Return prioritised recommendations
    # -------------------------------------------------

    return recommendations[:max_recommendations]