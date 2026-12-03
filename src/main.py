
"""
AgentTrace 3.0 - Intelligent Security Intelligence Pipeline

Connects:
- Machine-learning anomaly detection
- Risk classification
- Behavioural explanations
- Security recommendations
- Threat intelligence scoring
- Behavioural profiling
- Correlated threat pattern detection
- Evidence-based investigation
- Incident investigation reports

Produces:
- risk_report.csv
- threat_investigation_report.csv
"""

from pathlib import Path
import sys
import json

import pandas as pd

# =====================================================
# 1. PROJECT CONFIGURATION
# =====================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

DATA_PATH = PROJECT_ROOT / "data" / "processed" / "features.csv"

OUTPUT_PATH = PROJECT_ROOT / "data" / "processed" / "risk_report.csv"

INVESTIGATION_OUTPUT_PATH = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "threat_investigation_report.csv"
)

# Enhanced intelligence fields expected from the investigator.
INTELLIGENCE_FIELDS = [
    "threat_intelligence_score",
    "intelligence_level",
    "behavioural_profile",
    "correlated_patterns",
]

# =====================================================
# 2. IMPORT PROJECT MODULES
# =====================================================

from src.models.predict import predict_anomalies

from src.models.risk_classifier import classify_sessions

from src.models.explain import explain_behaviour

from src.models.recommendation_engine import (
    generate_security_recommendations
)

from src.models.threat_investigator import (
    investigate_sessions,
    export_investigation_report
)

# =====================================================
# 3. DATA VALIDATION
# =====================================================

def validate_dataframe(data, name):
    """Validate a pipeline DataFrame."""

    if not isinstance(data, pd.DataFrame):
        raise TypeError(
            f"{name} must return a pandas DataFrame."
        )

    if data.empty:
        raise ValueError(
            f"{name} returned an empty DataFrame."
        )

    return data.copy()

def ensure_session_ids(data):
    """Ensure every session has a stable identifier."""

    data = data.copy()

    if "session_id" not in data.columns:
        data["session_id"] = [
            f"SESSION_{index + 1:03d}"
            for index in range(len(data))
        ]

    data["session_id"] = (
        data["session_id"]
        .astype(str)
        .str.strip()
    )

    if data["session_id"].eq("").any():
        raise ValueError(
            "One or more sessions have empty session IDs."
        )

    if data["session_id"].duplicated().any():
        raise ValueError(
            "Duplicate session IDs detected. "
            "Each session must have a unique identifier."
        )

    return data

# =====================================================
# 4. BEHAVIOURAL EXPLANATION ENGINE
# =====================================================

def generate_explanation(row, reference_data):
    """Generate readable explanations for anomalies."""

    if (
        str(row.get("anomaly_label", ""))
        .strip()
        .upper() != "ANOMALY"
    ):
        return "No anomaly detected."

    findings = explain_behaviour(
        row,
        reference_data
    )

    if not findings:
        return (
            "Anomaly detected; no individual "
            "feature deviation identified."
        )

    explanation_blocks = []

    for item in findings:

        feature = str(
            item.get("feature", "Unknown")
        ).replace("_", " ").title()

        block = (
            f"FEATURE: {feature}\n"
            f"BEHAVIOUR: {item.get('behaviour', 'REVIEW')}\n"
            f"SEVERITY: {item.get('severity', 'UNKNOWN')}\n"
            f"PRIORITY: {item.get('priority', 'REVIEW')}\n"
            f"PRIORITY SCORE: {item.get('priority_score', 0)}\n"
            f"OBSERVED VALUE: {item.get('observed_value')}\n"
            f"FINDING: {item.get('explanation', 'Further investigation is recommended.')}"
        )

        explanation_blocks.append(block)

    return "\n\n".join(explanation_blocks)

# =====================================================
# 5. NORMAL REFERENCE DATA
# =====================================================

def build_normal_reference(predictions):
    """Build a reference population from normal sessions."""

    if "anomaly_label" not in predictions.columns:
        raise ValueError(
            "Predictions are missing anomaly_label."
        )

    normal_mask = (
        predictions["anomaly_label"]
        .astype(str)
        .str.strip()
        .str.upper()
        .eq("NORMAL")
    )

    excluded_columns = {
        "anomaly_label",
        "anomaly_score",
        "risk_level",
        "risk_score",
        "session_id",
        "timestamp",
    }

    behavioural_features = [
        column
        for column in predictions.columns
        if column not in excluded_columns
        and pd.api.types.is_numeric_dtype(
            predictions[column]
        )
    ]

    if not behavioural_features:
        raise ValueError(
            "No numeric behavioural features found."
        )

    normal_reference = predictions.loc[
        normal_mask,
        behavioural_features
    ].copy()

    print(
        f"Normal reference sessions: {len(normal_reference)}"
    )

    print(
        f"Excluded anomalous sessions: "
        f"{len(predictions) - len(normal_reference)}"
    )

    if len(normal_reference) < 5:
        print(
            "WARNING: Fewer than five normal reference "
            "sessions. Explanations may be less reliable."
        )

    return normal_reference

# =====================================================
# 6. SECURITY RECOMMENDATIONS
# =====================================================

def generate_recommendations(risk_report, normal_reference):
    """Generate and attach security recommendations."""

    results = risk_report.apply(
        lambda row: generate_security_recommendations(
            findings=explain_behaviour(
                row,
                normal_reference
            ),
            risk_level=row.get(
                "risk_level",
                "UNKNOWN"
            ),
            anomaly_label=row.get(
                "anomaly_label",
                "UNKNOWN"
            )
        ),
        axis=1
    )

    risk_report = risk_report.copy()

    risk_report["recommendation_count"] = (
        results.apply(len)
    )

    risk_report["recommendations"] = (
        results.apply(
            lambda items: "\n".join(
                (
                    f"[{item['priority']} | "
                    f"{item['severity']}] "
                    f"{item['category']}: "
                    f"{item['action']}"
                )
                for item in items
            )
        )
    )

    return risk_report

# =====================================================
# 7. INTELLIGENCE FIELD NORMALISATION
# =====================================================

def normalise_intelligence_fields(data):
    """
    Standardise enhanced intelligence field names.

    Supports common aliases from the intelligence engine.
    """

    data = data.copy()

    aliases = {
        "threat_intelligence_score": [
            "intelligence_score",
            "threat_score",
        ],
        "intelligence_level": [
            "threat_level",
            "threat_intelligence_level",
        ],
        "behavioural_profile": [
            "behavioral_profile",
        ],
        "correlated_patterns": [
            "correlated_threat_patterns",
            "threat_patterns",
        ],
    }

    for canonical, alternatives in aliases.items():

        if canonical in data.columns:
            continue

        for alternative in alternatives:

            if alternative in data.columns:
                data[canonical] = data[alternative]
                break

    return data

# =====================================================
# 8. SAFE INVESTIGATION MERGING
# =====================================================

def attach_investigation_results(
    risk_report,
    investigation_results
):
    """
    Merge all investigation intelligence into the risk report.

    Matching is performed using session_id.
    """

    if "session_id" not in risk_report.columns:
        raise ValueError(
            "Risk report is missing session_id."
        )

    if "session_id" not in investigation_results.columns:
        raise ValueError(
            "Investigation results are missing session_id."
        )

    risk_report = risk_report.copy()
    investigation_results = investigation_results.copy()

    risk_report["session_id"] = (
        risk_report["session_id"].astype(str).str.strip()
    )

    investigation_results["session_id"] = (
        investigation_results["session_id"]
        .astype(str)
        .str.strip()
    )

    if investigation_results["session_id"].duplicated().any():
        raise ValueError(
            "Duplicate session IDs found in investigation results."
        )

    # Keep every field returned by the investigator.
    # This allows new intelligence fields to flow through
    # without repeatedly changing the main pipeline.

    investigation_columns = [
        column
        for column in investigation_results.columns
        if column != "session_id"
    ]

    # Avoid duplicate columns if a field already exists
    # in the risk report.

    overlapping_columns = [
        column
        for column in investigation_columns
        if column in risk_report.columns
    ]

    if overlapping_columns:
        risk_report = risk_report.drop(
            columns=overlapping_columns
        )

    merged = risk_report.merge(
        investigation_results[
            ["session_id"] + investigation_columns
        ],
        on="session_id",
        how="left",
        validate="one_to_one",
        sort=False
    )

    if "investigation_status" in merged.columns:
        if merged["investigation_status"].isna().any():
            raise ValueError(
                "Some risk records were not matched "
                "to investigation results."
            )

    # Add canonical intelligence fields when the investigator
    # returned one of the supported aliases.

    merged = normalise_intelligence_fields(merged)

    return merged

# =====================================================
# 9. CSV SERIALISATION
# =====================================================

def prepare_risk_report_for_export(data):
    """
    Convert nested objects into valid JSON strings.

    Handles lists and dictionaries such as:
    - evidence
    - behavioural_profile
    - correlated_patterns
    - recommended_actions
    """

    export_data = data.copy()

    for column in export_data.columns:

        export_data[column] = export_data[column].apply(
            lambda value: json.dumps(
                value,
                ensure_ascii=False,
                default=str
            )
            if isinstance(value, (list, dict))
            else value
        )

    return export_data

# =====================================================
# 10. INTELLIGENCE SUMMARY
# =====================================================

def extract_intelligence_names(value, preferred_fields=None):
    """
    Safely extract readable intelligence names from:
    - Strings
    - Lists and tuples
    - Dictionaries
    - JSON-encoded strings
    - Dictionaries containing nested pattern/profile data

    Prevents unhashable dictionary errors during counting.
    """

    if preferred_fields is None:
        preferred_fields = [
            "pattern",
            "pattern_name",
            "profile",
            "profile_name",
            "name",
            "category",
            "indicator",
            "threat_pattern",
            "behaviour",
            "behavior"
        ]

    extracted = []

    # -------------------------------------------------
    # Handle missing values
    # -------------------------------------------------

    if value is None:
        return extracted

    if isinstance(value, float) and pd.isna(value):
        return extracted

    # -------------------------------------------------
    # Handle strings
    # -------------------------------------------------

    if isinstance(value, str):

        value = value.strip()

        if not value:
            return extracted

        # CSV may contain JSON-encoded lists/dictionaries.
        if value.startswith(("[", "{")):

            try:
                decoded = json.loads(value)

                if decoded != value:
                    return extract_intelligence_names(
                        decoded,
                        preferred_fields
                    )

            except (json.JSONDecodeError, TypeError):
                pass

        # Ordinary string is already a usable name.
        extracted.append(value)

        return extracted

    # -------------------------------------------------
    # Handle lists and tuples
    # -------------------------------------------------

    if isinstance(value, (list, tuple, set)):

        for item in value:

            extracted.extend(
                extract_intelligence_names(
                    item,
                    preferred_fields
                )
            )

        return extracted

    # -------------------------------------------------
    # Handle dictionaries
    # -------------------------------------------------

    if isinstance(value, dict):

        # First try known fields that contain a name.
        for field in preferred_fields:

            if field in value:

                extracted.extend(
                    extract_intelligence_names(
                        value[field],
                        preferred_fields
                    )
                )

                return extracted

        # If no known name field exists, inspect the
        # dictionary's string keys and nested values.
        for key, item in value.items():

            if not isinstance(key, str):
                continue

            # A mapping such as:
            # {"POSSIBLE_EXECUTION_LOOP": {...}}
            # should use the string key as the name.
            if isinstance(item, dict):

                extracted.append(key)

                continue

            # A mapping such as:
            # {"PROFILE_A": True}
            # should count the key only when enabled.
            if isinstance(item, bool):

                if item:
                    extracted.append(key)

                continue

            # A mapping such as:
            # {"PROFILE_A": 3}
            # should count the key when the value is
            # a meaningful non-zero number.
            if isinstance(item, (int, float)):

                if item != 0:
                    extracted.append(key)

                continue

            # Otherwise inspect the value recursively.
            extracted.extend(
                extract_intelligence_names(
                    item,
                    preferred_fields
                )
            )

        return extracted

    # -------------------------------------------------
    # Ignore unsupported values
    # -------------------------------------------------

    return extracted

def print_intelligence_summary(investigation_results):
    """
    Print enhanced intelligence metrics.

    Supports nested intelligence data and safely handles
    dictionary-based profiles and correlated patterns.
    """

    investigation_results = (
        normalise_intelligence_fields(
            investigation_results
        )
    )

    print("\nTHREAT INTELLIGENCE SUMMARY")

    # -------------------------------------------------
    # A. Intelligence score
    # -------------------------------------------------

    if "threat_intelligence_score" in investigation_results.columns:

        scores = pd.to_numeric(
            investigation_results[
                "threat_intelligence_score"
            ],
            errors="coerce"
        )

        scores = scores.dropna()

        if not scores.empty:

            print(
                f"Average intelligence score: "
                f"{scores.mean():.2f}/100"
            )

            print(
                f"Maximum intelligence score: "
                f"{scores.max():.2f}/100"
            )

        else:

            print(
                "No valid intelligence scores available."
            )

    else:

        print(
            "Threat intelligence score not returned "
            "by the investigator."
        )

    # -------------------------------------------------
    # B. Intelligence level
    # -------------------------------------------------

    if "intelligence_level" in investigation_results.columns:

        levels = (
            investigation_results[
                "intelligence_level"
            ]
            .dropna()
            .astype(str)
            .str.strip()
        )

        levels = levels[levels != ""]

        print("\nINTELLIGENCE LEVEL DISTRIBUTION")

        if not levels.empty:

            print(
                levels.value_counts()
            )

        else:

            print(
                "No intelligence levels returned."
            )

    else:

        print(
            "Intelligence level not returned "
            "by the investigator."
        )

    # -------------------------------------------------
    # C. Behavioural profiles
    # -------------------------------------------------

    if "behavioural_profile" in investigation_results.columns:

        print("\nBEHAVIOURAL PROFILES")

        profile_counts = {}

        for value in investigation_results[
            "behavioural_profile"
        ]:

            profile_names = extract_intelligence_names(
                value,
                preferred_fields=[
                    "profile",
                    "profile_name",
                    "name",
                    "category",
                    "behaviour",
                    "behavior",
                    "indicator"
                ]
            )

            # Only count string names.
            for profile in profile_names:

                if not isinstance(profile, str):
                    continue

                profile = profile.strip()

                if not profile:
                    continue

                profile_counts[profile] = (
                    profile_counts.get(profile, 0) + 1
                )

        if profile_counts:

            print(
                pd.Series(profile_counts)
                .sort_values(ascending=False)
            )

        else:

            print(
                "No behavioural profiles returned."
            )

    # -------------------------------------------------
    # D. Correlated threat patterns
    # -------------------------------------------------

    if "correlated_patterns" in investigation_results.columns:

        print("\nCORRELATED THREAT PATTERNS")

        pattern_counts = {}

        for value in investigation_results[
            "correlated_patterns"
        ]:

            pattern_names = extract_intelligence_names(
                value,
                preferred_fields=[
                    "pattern",
                    "pattern_name",
                    "threat_pattern",
                    "name",
                    "category",
                    "indicator"
                ]
            )

            # Dictionary objects are converted to names
            # before they are used as dictionary keys.
            for pattern in pattern_names:

                if not isinstance(pattern, str):
                    continue

                pattern = pattern.strip()

                if not pattern:
                    continue

                pattern_counts[pattern] = (
                    pattern_counts.get(pattern, 0) + 1
                )

        if pattern_counts:

            print(
                pd.Series(pattern_counts)
                .sort_values(ascending=False)
            )

        else:

            print(
                "No correlated patterns returned."
            )

# =====================================================
# 11. MAIN EXECUTION PIPELINE
# =====================================================

def main():

    print("\n" + "=" * 65)
    print("             AGENTTRACE 3.0")
    print("       SECURITY INTELLIGENCE PIPELINE")
    print("=" * 65)

    try:

        # ---------------------------------------------
        # STEP 1: LOAD DATA
        # ---------------------------------------------

        print("\n[1/6] Loading behavioural dataset...")

        if not DATA_PATH.exists():
            raise FileNotFoundError(
                f"Dataset not found: {DATA_PATH}"
            )

        data = pd.read_csv(DATA_PATH)

        data = validate_dataframe(
            data,
            "Behavioural dataset"
        )

        data = ensure_session_ids(data)

        print(
            f"Loaded {len(data)} behavioural sessions."
        )

        # ---------------------------------------------
        # STEP 2: ANOMALY DETECTION
        # ---------------------------------------------

        print("\n[2/6] Running anomaly detection...")

        predictions = predict_anomalies(data)

        predictions = validate_dataframe(
            predictions,
            "Anomaly detection"
        )

        predictions = ensure_session_ids(predictions)

        PREDICTIONS_PATH = (
            DATA_PATH.parent / "predictions.csv"
        )

        predictions.to_csv(
            PREDICTIONS_PATH,
            index=False
        )

        print(
            f"Predictions saved: {PREDICTIONS_PATH}"
        )

        if "anomaly_label" not in predictions.columns:
            raise ValueError(
                "Anomaly detection did not produce anomaly_label."
            )

        if set(predictions["session_id"]) != set(data["session_id"]):
            raise ValueError(
                "Prediction session IDs do not match input sessions."
            )

        print("Anomaly detection completed.")

        print("\nPrediction summary:")
        print(
            predictions["anomaly_label"].value_counts()
        )

        # ---------------------------------------------
        # STEP 3: RISK CLASSIFICATION
        # ---------------------------------------------

        print("\n[3/6] Classifying behavioural risks...")

        risk_report = classify_sessions(
            predictions
        )

        risk_report = validate_dataframe(
            risk_report,
            "Risk classification"
        )

        risk_report = ensure_session_ids(risk_report)

        if "risk_level" not in risk_report.columns:
            raise ValueError(
                "Risk classifier did not produce risk_level."
            )

        print("Risk classification completed.")

        print("\nRisk distribution:")
        print(
            risk_report["risk_level"].value_counts()
        )

        # ---------------------------------------------
        # STEP 4: BEHAVIOURAL EXPLANATIONS
        # ---------------------------------------------

        print(
            "\n[4/6] Generating behavioural explanations..."
        )

        normal_reference = build_normal_reference(
            predictions
        )

        risk_report["explanation"] = (
            risk_report.apply(
                lambda row: generate_explanation(
                    row,
                    normal_reference
                ),
                axis=1
            )
        )

        print("Behavioural explanations generated.")

        # ---------------------------------------------
        # STEP 5: SECURITY RECOMMENDATIONS
        # ---------------------------------------------

        print(
            "\n[5/6] Generating security recommendations..."
        )

        risk_report = generate_recommendations(
            risk_report,
            normal_reference
        )

        print("Security recommendations generated.")

        # ---------------------------------------------
        # STEP 6: THREAT INTELLIGENCE INVESTIGATION
        # ---------------------------------------------

        print(
            "\n[6/6] Running threat intelligence investigation..."
        )

        investigation_results = investigate_sessions(
            risk_report
        )

        investigation_results = validate_dataframe(
            investigation_results,
            "Threat intelligence investigation"
        )

        investigation_results = ensure_session_ids(
            investigation_results
        )

        investigation_results = normalise_intelligence_fields(
            investigation_results
        )

        print("Threat intelligence investigation completed.")

        # ---------------------------------------------
        # MERGE INTELLIGENCE INTO RISK REPORT
        # ---------------------------------------------

        risk_report = attach_investigation_results(
            risk_report,
            investigation_results
        )

        # ---------------------------------------------
        # EXPORT 1: INVESTIGATION REPORT
        # ---------------------------------------------

        print(
            "\nExporting threat investigation report..."
        )

        investigation_file = export_investigation_report(
            investigation_results,
            INVESTIGATION_OUTPUT_PATH
        )

        print(
            f"Investigation report saved:\n{investigation_file}"
        )

        # ---------------------------------------------
        # EXPORT 2: COMPLETE RISK REPORT
        # ---------------------------------------------

        print(
            "\nExporting complete security intelligence report..."
        )

        OUTPUT_PATH.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        export_data = prepare_risk_report_for_export(
            risk_report
        )

        export_data.to_csv(
            OUTPUT_PATH,
            index=False
        )

        # ---------------------------------------------
        # FINAL PIPELINE SUMMARY
        # ---------------------------------------------

        print("\n" + "=" * 65)
        print("          AGENTTRACE 3.0 SUMMARY")
        print("=" * 65)

        print(
            f"\nTotal sessions analysed: {len(risk_report)}"
        )

        print("\nANOMALY DISTRIBUTION")
        print(
            risk_report["anomaly_label"].value_counts()
        )

        print("\nRISK DISTRIBUTION")
        print(
            risk_report["risk_level"].value_counts()
        )

        if "investigation_priority" in investigation_results.columns:

            print("\nINVESTIGATION PRIORITIES")

            print(
                investigation_results[
                    "investigation_priority"
                ].value_counts()
            )

        if "investigation_status" in investigation_results.columns:

            print("\nINVESTIGATION STATUS")

            print(
                investigation_results[
                    "investigation_status"
                ].value_counts()
            )

        if "evidence_count" in investigation_results.columns:

            total_evidence = int(
                pd.to_numeric(
                    investigation_results["evidence_count"],
                    errors="coerce"
                ).fillna(0).sum()
            )

            print(
                f"\nTotal behavioural indicators identified: "
                f"{total_evidence}"
            )

        # Enhanced intelligence metrics.

        print_intelligence_summary(
            investigation_results
        )

        print("\nGENERATED REPORTS")

        print(f"\nRisk report:\n{OUTPUT_PATH}")

        print(
            f"\nThreat investigation report:\n"
            f"{INVESTIGATION_OUTPUT_PATH}"
        )

        print("\n" + "=" * 65)

        print(
            "AGENTTRACE 3.0 PIPELINE COMPLETED SUCCESSFULLY!"
        )

        print("=" * 65)

    except Exception as error:

        print("\nPIPELINE EXECUTION FAILED")

        print(f"Error: {error}")

        raise

# =====================================================
# 12. EXECUTION ENTRY POINT
# =====================================================

if __name__ == "__main__":
    main()