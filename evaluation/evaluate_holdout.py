from pathlib import Path

import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    classification_report,
)

from src.models.train import (
    FEATURE_COLUMNS,
    build_model,
    prepare_features,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]

FEATURES_PATH = (
    PROJECT_ROOT / "data" / "processed" / "features.csv"
)

LABELS_PATH = (
    PROJECT_ROOT / "data" / "processed" / "synthetic_labels.csv"
)


def main():

    print("=" * 60)
    print("AGENTTRACE - HOLDOUT EVALUATION")
    print("=" * 60)

    features = pd.read_csv(FEATURES_PATH)
    labels = pd.read_csv(LABELS_PATH)

    data = features.merge(
        labels,
        on="session_id",
        how="inner",
        validate="one_to_one",
    )

    if len(data) != 60:
        raise ValueError(
            f"Expected 60 sessions, got {len(data)}"
        )

    # Split sessions into training and testing sets.
    # Stratification preserves the normal/suspicious ratio.
    train_data, test_data = train_test_split(
        data,
        test_size=0.30,
        random_state=42,
        stratify=data["ground_truth"],
    )

    # Train only on normal sessions.
    normal_train = train_data[
        train_data["ground_truth"] == "NORMAL"
    ]

    if len(normal_train) < 5:
        raise ValueError(
            "Not enough normal training sessions."
        )

    X_train = prepare_features(normal_train)

    X_test = prepare_features(test_data)

    y_true = test_data["ground_truth"].map({
        "NORMAL": "NORMAL",
        "SUSPICIOUS": "ANOMALY",
    })

    print("\nDATA SPLIT")
    print("-" * 40)
    print("Total sessions:", len(data))
    print("Training sessions:", len(normal_train))
    print("Held-out test sessions:", len(test_data))
    print("Test normal:", (y_true == "NORMAL").sum())
    print("Test suspicious:", (y_true == "ANOMALY").sum())

    # Build and fit a fresh model.
    model = build_model()

    print("\nTraining on normal sessions only...")
    model.fit(X_train)

    # Predict only on held-out sessions.
    raw_predictions = model.predict(X_test)

    y_pred = pd.Series(
        [
            "ANOMALY" if value == -1 else "NORMAL"
            for value in raw_predictions
        ],
        index=test_data.index,
    )

    print("\nHOLDOUT RESULTS")
    print("-" * 40)

    print(
        "Accuracy:",
        round(accuracy_score(y_true, y_pred), 4),
    )

    print("\nConfusion Matrix")
    print("Rows = Actual | Columns = Predicted")
    print("Order: NORMAL, ANOMALY")

    print(
        confusion_matrix(
            y_true,
            y_pred,
            labels=["NORMAL", "ANOMALY"],
        )
    )

    print("\nClassification Report")

    print(
        classification_report(
            y_true,
            y_pred,
            labels=["NORMAL", "ANOMALY"],
            target_names=["NORMAL", "SUSPICIOUS"],
            zero_division=0,
        )
    )

    # Identify false positives and false negatives.
    results = test_data[
        ["session_id", "ground_truth"]
    ].copy()

    results["predicted_label"] = y_pred

    false_positives = results[
        (results["ground_truth"] == "NORMAL")
        & (results["predicted_label"] == "ANOMALY")
    ]

    false_negatives = results[
        (results["ground_truth"] == "SUSPICIOUS")
        & (results["predicted_label"] == "NORMAL")
    ]

    print("\nFalse-positive sessions:")
    print(
        false_positives["session_id"].tolist()
        if not false_positives.empty
        else "None"
    )

    print("\nMissed suspicious sessions:")
    print(
        false_negatives["session_id"].tolist()
        if not false_negatives.empty
        else "None"
    )

    output_path = (
        PROJECT_ROOT
        / "evaluation"
        / "holdout_predictions.csv"
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    results.to_csv(
        output_path,
        index=False,
    )

    print("\nHoldout predictions saved to:")
    print(output_path)


if __name__ == "__main__":
    main()
