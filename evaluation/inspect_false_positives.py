from pathlib import Path

import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parents[1]

PREDICTIONS_PATH = (
    PROJECT_ROOT
    / "evaluation"
    / "holdout_predictions.csv"
)

FEATURES_PATH = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "features.csv"
)

LABELS_PATH = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "synthetic_labels.csv"
)


def main():

    predictions = pd.read_csv(
        PREDICTIONS_PATH
    )

    features = pd.read_csv(
        FEATURES_PATH
    )

    labels = pd.read_csv(
        LABELS_PATH
    )

    # Combine predictions, features, and true labels.
    data = predictions.merge(
        features,
        on="session_id",
        how="left",
    )

    data = data.merge(
        labels,
        on="session_id",
        how="left",
        suffixes=("", "_source"),
    )

    # Identify false positives.
    false_positives = data[
        (data["ground_truth"] == "NORMAL")
        & (data["predicted_label"] == "ANOMALY")
    ]

    # Correctly classified normal sessions.
    correct_normal = data[
        (data["ground_truth"] == "NORMAL")
        & (data["predicted_label"] == "NORMAL")
    ]

    # Suspicious sessions detected by the model.
    detected_suspicious = data[
        (data["ground_truth"] == "SUSPICIOUS")
        & (data["predicted_label"] == "ANOMALY")
    ]

    feature_columns = [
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

    print("\nFALSE POSITIVES")
    print("=" * 70)

    print(
        false_positives[
            ["session_id"] + feature_columns
        ].to_string(index=False)
    )

    print("\nGROUP MEDIAN COMPARISON")
    print("=" * 70)

    groups = {
        "False positives": false_positives,
        "Correct normal": correct_normal,
        "Detected suspicious": detected_suspicious,
    }

    comparison = pd.DataFrame({
        name: group[feature_columns].median()
        for name, group in groups.items()
    })

    print(
        comparison.round(3).to_string()
    )

    print("\nInspection completed.")


if __name__ == "__main__":
    main()