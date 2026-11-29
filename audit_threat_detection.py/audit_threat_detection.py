"""
AgentTrace 3.0 - Threat Detection Quality Audit

Audits the rule-based threat investigator using controlled synthetic sessions.
This checks configured detection rules, correlated patterns, investigation
status, and selected threshold boundaries. It does not validate the feature
extractor or retrain/evaluate the Isolation Forest model.

Run from the AgentTrace project root:
    python audit_threat_detection.py
"""

from __future__ import annotations

from typing import Any

from src.models.threat_investigator import (
    extract_threat_evidence,
    correlate_threat_indicators,
    investigate_session,
)

PASS = 0
FAIL = 0


def report_check(name: str, condition: bool, detail: str = "") -> None:
    global PASS, FAIL
    if condition:
        PASS += 1
        print(f"[PASS] {name}")
    else:
        FAIL += 1
        print(f"[FAIL] {name}" + (f" — {detail}" if detail else ""))


def base_session(**overrides: Any) -> dict[str, Any]:
    """A deliberately ordinary session with all investigator features present."""
    session = {
        "session_id": "AUDIT_NORMAL",
        "risk_level": "LOW",
        "anomaly_label": "NORMAL",
        "tool_use_count": 12,
        "action_count": 35,
        "instruction_count": 20,
        "repeated_action_ratio": 0.15,
        "action_interval_std": 2.5,
        "action_rate": 0.8,
        "unique_tools": 4,
        "mean_instruction_delay": 4.0,
    }
    session.update(overrides)
    return session


def indicators_for(session: dict[str, Any]) -> set[str]:
    result = extract_threat_evidence(session)
    return {item["indicator"] for item in result["evidence"]}


def patterns_for(session: dict[str, Any]) -> set[str]:
    evidence = extract_threat_evidence(session)["evidence"]
    patterns = correlate_threat_indicators(evidence)
    return {item["pattern"] for item in patterns}


def audit_scenarios() -> None:
    print("\n1) REALISTIC BEHAVIOUR SCENARIOS")
    print("-" * 55)

    # Execution loop: repetition + rapid action rate, without requiring high volume.
    loop = base_session(
        session_id="AUDIT_LOOP",
        repeated_action_ratio=0.82,
        action_rate=2.6,
        action_count=45,
    )
    loop_indicators = indicators_for(loop)
    loop_patterns = patterns_for(loop)
    report_check(
        "Execution loop indicators detected",
        {"repeated_actions", "rapid_execution"} <= loop_indicators,
        f"indicators={sorted(loop_indicators)}",
    )
    report_check(
        "Execution loop correlation produced",
        "POSSIBLE_EXECUTION_LOOP" in loop_patterns,
        f"patterns={sorted(loop_patterns)}",
    )

    # Excessive tool use + action volume.
    tool_abuse = base_session(
        session_id="AUDIT_TOOL_ABUSE",
        tool_use_count=175,
        action_count=165,
    )
    tool_indicators = indicators_for(tool_abuse)
    tool_patterns = patterns_for(tool_abuse)
    report_check(
        "Excessive tool and action volume detected",
        {"tool_abuse", "action_abuse"} <= tool_indicators,
        f"indicators={sorted(tool_indicators)}",
    )
    report_check(
        "Tool execution abuse correlation produced",
        "POSSIBLE_TOOL_EXECUTION_ABUSE" in tool_patterns,
        f"patterns={sorted(tool_patterns)}",
    )

    # Instruction/action mismatch: many instructions, few actions.
    mismatch = base_session(
        session_id="AUDIT_INSTRUCTION_MISMATCH",
        instruction_count=120,
        action_count=5,
    )
    mismatch_indicators = indicators_for(mismatch)
    mismatch_patterns = patterns_for(mismatch)
    report_check(
        "Instruction/action imbalance detected",
        "instruction_action_imbalance" in mismatch_indicators,
        f"indicators={sorted(mismatch_indicators)}",
    )
    report_check(
        "Instruction mismatch pattern produced",
        "POSSIBLE_INSTRUCTION_EXECUTION_MISMATCH" in mismatch_patterns,
        f"patterns={sorted(mismatch_patterns)}",
    )

    # Timing irregularity: two or more configured timing indicators.
    timing = base_session(
        session_id="AUDIT_TIMING",
        action_interval_std=21,
        action_rate=2.2,
        mean_instruction_delay=31,
    )
    timing_indicators = indicators_for(timing)
    timing_patterns = patterns_for(timing)
    report_check(
        "Multiple timing indicators detected",
        {"irregular_timing", "rapid_execution", "instruction_delay"}
        <= timing_indicators,
        f"indicators={sorted(timing_indicators)}",
    )
    report_check(
        "Timing irregularity correlation produced",
        "POSSIBLE_TIMING_IRREGULARITY" in timing_patterns,
        f"patterns={sorted(timing_patterns)}",
    )


def audit_threshold_boundaries() -> None:
    print("\n2) RULE THRESHOLD BOUNDARIES")
    print("-" * 55)

    cases = [
        ("tool_use_count at 150 does not trigger", {"tool_use_count": 150}, "tool_abuse", False),
        ("tool_use_count above 150 triggers", {"tool_use_count": 151}, "tool_abuse", True),
        ("action_count at 150 does not trigger", {"action_count": 150}, "action_abuse", False),
        ("action_count above 150 triggers", {"action_count": 151}, "action_abuse", True),
        ("instruction_count at 100 does not trigger", {"instruction_count": 100}, "instruction_anomaly", False),
        ("instruction_count above 100 triggers", {"instruction_count": 101}, "instruction_anomaly", True),
        ("repetition at 0.70 does not trigger", {"repeated_action_ratio": 0.70}, "repeated_actions", False),
        ("repetition above 0.70 triggers", {"repeated_action_ratio": 0.71}, "repeated_actions", True),
        ("action_rate at 2.0 does not trigger", {"action_rate": 2.0}, "rapid_execution", False),
        ("action_rate above 2.0 triggers", {"action_rate": 2.01}, "rapid_execution", True),
        ("timing std at 20 does not trigger", {"action_interval_std": 20}, "irregular_timing", False),
        ("timing std above 20 triggers", {"action_interval_std": 20.1}, "irregular_timing", True),
        ("instruction delay at 30 does not trigger", {"mean_instruction_delay": 30}, "instruction_delay", False),
        ("instruction delay above 30 triggers", {"mean_instruction_delay": 30.1}, "instruction_delay", True),
        ("unique_tools at 1 triggers limited diversity", {"unique_tools": 1}, "limited_tool_diversity", True),
        ("unique_tools above 1 does not trigger", {"unique_tools": 2}, "limited_tool_diversity", False),
    ]

    for name, values, indicator, expected in cases:
        found = indicator in indicators_for(base_session(**values))
        report_check(name, found == expected, f"expected={expected}, actual={found}")


def audit_investigation_output() -> None:
    print("\n3) END-TO-END INVESTIGATION OUTPUT")
    print("-" * 55)

    suspicious = base_session(
        session_id="AUDIT_END_TO_END_LOOP",
        risk_level="HIGH",
        anomaly_label="ANOMALY",
        repeated_action_ratio=0.9,
        action_rate=3.0,
    )
    result = investigate_session(suspicious)

    report_check(
        "Investigation status reflects rule evidence",
        result.get("investigation_status") == "SUSPICIOUS_ACTIVITY_DETECTED",
        f"status={result.get('investigation_status')}",
    )
    report_check(
        "Evidence is included in investigation result",
        result.get("evidence_count", 0) >= 2
        and isinstance(result.get("evidence"), list),
        f"evidence_count={result.get('evidence_count')}",
    )
    report_check(
        "Correlated execution-loop pattern included",
        any(
            item.get("pattern") == "POSSIBLE_EXECUTION_LOOP"
            for item in result.get("threat_patterns", [])
        ),
        f"patterns={result.get('threat_patterns')}",
    )
    report_check(
        "Threat score is bounded 0-100",
        isinstance(result.get("threat_intelligence_score"), int)
        and 0 <= result["threat_intelligence_score"] <= 100,
        f"score={result.get('threat_intelligence_score')}",
    )
    report_check(
        "Threat intelligence level is returned",
        result.get("threat_intelligence_level")
        in {"LOW", "MEDIUM", "HIGH", "CRITICAL"},
        f"level={result.get('threat_intelligence_level')}",
    )

    normal = base_session()
    normal_result = investigate_session(normal)
    report_check(
        "Ordinary session does not create rule evidence",
        normal_result.get("evidence_count") == 0,
        f"evidence_count={normal_result.get('evidence_count')}",
    )
    report_check(
        "Ordinary session status is not suspicious",
        normal_result.get("investigation_status") == "NO_ANOMALY_DETECTED",
        f"status={normal_result.get('investigation_status')}",
    )


def main() -> None:
    print("=" * 65)
    print("AGENTTRACE 3.0 - THREAT DETECTION QUALITY AUDIT")
    print("=" * 65)
    print("Testing rule evidence, correlation, thresholds, and investigation output.")

    audit_scenarios()
    audit_threshold_boundaries()
    audit_investigation_output()

    total = PASS + FAIL
    print("\n" + "=" * 65)
    print(f"AUDIT RESULT: {PASS}/{total} checks passed; {FAIL} failed.")
    print("=" * 65)

    if FAIL:
        raise SystemExit(1)

    print("All configured threat-detection quality checks passed.")
    print("Note: these are controlled synthetic tests, not a benchmark of real-world attack detection.")


if __name__ == "__main__":
    main()
