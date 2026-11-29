from pathlib import Path

import pandas as pd

from src.models.risk_classifier import (
    classify_risk,
    classify_sessions,
    generate_feature_alerts,
    classify_feature_severity,
)


# =====================================================
# 1. CLASSIFIER BOUNDARY TESTS
# =====================================================

TEST_CASES = [
    ("Normal low score", 0.01, "normal", "LOW"),
    ("Anomaly below LOW threshold", 0.04, "anomaly", "MODERATE"),
    ("Anomaly at HIGH threshold", 0.10, "anomaly", "HIGH"),
    ("Anomaly at CRITICAL threshold", 0.20, "anomaly", "CRITICAL"),
    ("Normal with high score", 0.25, "normal", "MODERATE"),
]


def run_boundary_tests():
    print("\n" + "=" * 60)
    print("RISK CLASSIFIER BOUNDARY TESTS")
    print("=" * 60)

    results = []

    for name, score, label, expected in TEST_CASES:
        result = classify_risk(
            anomaly_score=score,
            anomaly_label=label,
            session_data={}
        )

        actual = result["risk_level"]
        passed = actual == expected

        results.append({
            "test": name,
            "score": score,
            "label": label,
            "expected": expected,
            "actual": actual,
            "result": "PASS" if passed else "FAIL"
        })

    test_df = pd.DataFrame(results)
    print(test_df.to_string(index=False))

    failures = test_df[test_df["result"] == "FAIL"]
    print(f"\nPassed: {len(test_df) - len(failures)}/{len(test_df)}")

    if not failures.empty:
        print("\nBoundary test failures detected.")

    return test_df


# =====================================================
# 2. REAL PREDICTION SCORE AUDIT
# =====================================================

def audit_predictions():
    print("\n" + "=" * 60)
    print("REAL AGENTTRACE PREDICTION AUDIT")
    print("=" * 60)

    project_root = Path(__file__).resolve().parent
    predictions_path = (
        project_root / "data" / "processed" / "predictions.csv"
    )

    if not predictions_path.exists():
        print("\nPredictions file not found:")
        print(predictions_path)
        return

    data = pd.read_csv(predictions_path)
    required = ["anomaly_score", "anomaly_label"]
    missing = [column for column in required if column not in data.columns]

    if missing:
        print(f"\nMissing required columns: {missing}")
        return

    print(f"\nTotal sessions: {len(data)}")
    print("\nAnomaly label distribution:")
    print(data["anomaly_label"].value_counts(dropna=False))

    print("\nAnomaly score statistics:")
    print(data["anomaly_score"].describe())

    print("\nScore range:")
    print("Minimum:", data["anomaly_score"].min())
    print("Maximum:", data["anomaly_score"].max())

    print("\nRisk level distribution:")
    classified = classify_sessions(data)
    print(classified["risk_level"].value_counts(dropna=False))

    print("\nSessions with NORMAL label but score >= 0.10:")
    disagreement = classified[
        (classified["anomaly_label"].astype(str).str.lower() == "normal")
        & (classified["anomaly_score"] >= 0.10)
    ]

    if disagreement.empty:
        print("None")
    else:
        columns = [
            column
            for column in [
                "session_id", "anomaly_label", "anomaly_score", "risk_level"
            ]
            if column in disagreement.columns
        ]
        print(disagreement[columns].to_string(index=False))


# =====================================================
# 3. FEATURE-BASED ESCALATION TEST
# =====================================================

def test_feature_escalation():
    print("\n" + "=" * 60)
    print("FEATURE-BASED RISK ESCALATION TEST")
    print("=" * 60)

    test_session = {
        "tool_use_count": 490,
        "action_count": 495,
        "repeated_action_ratio": 0.95,
        "instruction_count": 50,
    }

    result = classify_risk(
        anomaly_score=0.01,
        anomaly_label="normal",
        session_data=test_session
    )

    print("Original anomaly score: 0.01")
    print("Original anomaly label: NORMAL")
    print("Expected risk level: CRITICAL")
    print("Actual risk level:", result["risk_level"])
    print("Risk reason:", result["risk_reason"])

    if result["risk_level"] == "CRITICAL":
        print("\nFEATURE ESCALATION TEST: PASS")
    else:
        print("\nFEATURE ESCALATION TEST: FAIL")


# =====================================================
# 4. ROBUSTNESS TESTS
# =====================================================

def test_robustness():
    print("\n" + "=" * 60)
    print("RISK CLASSIFIER ROBUSTNESS TESTS")
    print("=" * 60)

    tests_passed = 0
    tests_total = 0

    def check(name, test_function):
        nonlocal tests_passed, tests_total
        tests_total += 1

        try:
            test_function()
            print(f"{name:<40} PASS")
            tests_passed += 1
        except Exception as error:
            print(f"{name:<40} FAIL")
            print("  Reason:", error)

    def expect_value_error(function):
        try:
            function()
        except ValueError:
            return

        raise AssertionError("Expected ValueError, but no error was raised.")

    check(
        "Missing anomaly score",
        lambda: expect_value_error(lambda: classify_risk(None, "normal"))
    )

    check(
        "Invalid text anomaly score",
        lambda: expect_value_error(lambda: classify_risk("abc", "normal"))
    )

    check(
        "NaN anomaly score",
        lambda: expect_value_error(
            lambda: classify_risk(float("nan"), "normal")
        )
    )

    check(
        "Infinite anomaly score",
        lambda: expect_value_error(
            lambda: classify_risk(float("inf"), "normal")
        )
    )

    def test_negative_score():
        result = classify_risk(-0.5, "normal")
        assert result["risk_score"] == 0

    check("Negative score clipping", test_negative_score)

    def test_high_score():
        result = classify_risk(1.5, "anomaly")
        assert result["risk_score"] == 100
        assert result["risk_level"] == "CRITICAL"

    check("Score above 1 clipping", test_high_score)

    def test_unknown_label():
        result = classify_risk(0.01, "unknown")
        assert result["risk_level"] == "MODERATE"

    check("Unknown anomaly label", test_unknown_label)

    def test_missing_features():
        result = classify_risk(0.01, "normal", session_data={})
        assert result["risk_level"] == "LOW"

    check("Missing behavioural features", test_missing_features)

    def test_missing_label():
        result = classify_risk(0.01, None)
        assert result["risk_level"] == "MODERATE"

    check("Missing anomaly label", test_missing_label)

    print("\nRobustness tests passed:", tests_passed, "/", tests_total)


# =====================================================
# 5. FEATURE THRESHOLD AUDIT
# =====================================================

def test_feature_thresholds():
    print("\n" + "=" * 60)
    print("FEATURE THRESHOLD AUDIT")
    print("=" * 60)

    tests_passed = 0
    tests_total = 0

    def check(name, test_function):
        nonlocal tests_passed, tests_total
        tests_total += 1

        try:
            test_function()
            print(f"{name:<45} PASS")
            tests_passed += 1
        except Exception as error:
            print(f"{name:<45} FAIL")
            print("  Reason:", error)

    # Instruction count at 40 should not alert.
    def test_instruction_boundary():
        alerts = generate_feature_alerts({"instruction_count": 40})
        assert not any(
            "instruction volume" in alert.lower()
            for alert in alerts
        )

    check("Instruction count at 40", test_instruction_boundary)

    # Instruction count above 40 should alert.
    def test_instruction_alert():
        alerts = generate_feature_alerts({"instruction_count": 41})
        assert any(
            "instruction volume" in alert.lower()
            for alert in alerts
        )

    check("Instruction count above 40", test_instruction_alert)

    # Action count below 10 should trigger a low-activity alert.
    def test_low_action_alert():
        alerts = generate_feature_alerts({"action_count": 9})
        assert any("action" in alert.lower() for alert in alerts)

    check("Action count below 10", test_low_action_alert)

    # Action count at 10 should not trigger the low-activity rule.
    def test_action_boundary():
        alerts = generate_feature_alerts({"action_count": 10})
        assert not any("low" in alert.lower() for alert in alerts)

    check("Action count at 10", test_action_boundary)

    # Repeated action ratio at 0.80 should alert.
    def test_repeated_action_alert():
        alerts = generate_feature_alerts({"repeated_action_ratio": 0.80})
        assert any("repeated" in alert.lower() for alert in alerts)

    check("Repeated action ratio at 0.80", test_repeated_action_alert)

    # Tool usage above 100 should alert.
    def test_tool_usage_alert():
        alerts = generate_feature_alerts({"tool_use_count": 101})
        assert any("tool" in alert.lower() for alert in alerts)

    check("Tool usage above 100", test_tool_usage_alert)

    # Severe combined behaviour should classify as CRITICAL.
    def test_critical_feature_severity():
        severity = classify_feature_severity({
            "tool_use_count": 151,
            "action_count": 151,
            "repeated_action_ratio": 0.91,
        })
        assert severity == "CRITICAL"

    check("Severe feature pattern -> CRITICAL", test_critical_feature_severity)

    # Low activity alone must not become CRITICAL.
    def test_low_activity_not_critical():
        severity = classify_feature_severity({
            "action_count": 3,
            "tool_use_count": 0,
            "repeated_action_ratio": 0.0,
        })
        assert severity != "CRITICAL"

    check("Low activity is not CRITICAL", test_low_activity_not_critical)

    print(
        "\nFeature threshold tests passed:",
        tests_passed,
        "/",
        tests_total
    )


# =====================================================
# 6. RUN COMPLETE AUDIT
# =====================================================

if __name__ == "__main__":
    run_boundary_tests()
    audit_predictions()
    test_feature_escalation()
    test_robustness()
    test_feature_thresholds()
