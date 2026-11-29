
"""
AgentTrace - Anomaly Detection Prediction Module

Loads the trained Isolation Forest model and predicts
unusual behavioural patterns in AI agents.

Provides:
- Validated model loading
- Behavioural feature preparation
- Anomaly prediction
- Normalised anomaly scoring (0-1)
- Structured prediction results
- Suspicious session investigation output
"""

from pathlib import Path

import numpy as np
import pandas as pd
import joblib

try:
    from .train import FEATURE_COLUMNS, MODEL_PATH
except ImportError:
    from train import FEATURE_COLUMNS, MODEL_PATH

# =====================================================
# 1. LOAD TRAINED ANOMALY MODEL
# =====================================================

def load_model(path=MODEL_PATH):
    """Load the trained Isolation Forest model."""

    path = Path(path)

    if not path.exists():
        raise FileNotFoundError(
            f"Trained model not found: {path}. "
            "Run train.py before making predictions."
        )

    model = joblib.load(path)

    if not hasattr(model, "predict"):
        raise TypeError(
            "Loaded model does not support prediction."
        )

    if not hasattr(model, "decision_function"):
        raise TypeError(
            "Loaded model does not support decision_function."
        )

    return model

# =====================================================
# 2. PREPARE BEHAVIOURAL FEATURES
# =====================================================

def prepare_features(data):
    """
    Validate and prepare behavioural features.

    Accepts a dictionary or pandas DataFrame.
    Preserves the exact training feature order.
    """

    if isinstance(data, dict):
        data = pd.DataFrame([data])

    elif isinstance(data, pd.DataFrame):
        data = data.copy()

    else:
        raise TypeError(
            "Input must be a dictionary or pandas DataFrame."
        )

    if data.empty:
        raise ValueError(
            "Input dataset contains no sessions."
        )

    if not data.columns.is_unique:
        raise ValueError(
            "Input contains duplicate column names."
        )

    missing = set(FEATURE_COLUMNS) - set(data.columns)

    if missing:
        raise ValueError(
            f"Missing behavioural features: {sorted(missing)}"
        )

    features = data[FEATURE_COLUMNS].copy()

    features = features.apply(
        pd.to_numeric,
        errors="coerce"
    )

    features = features.replace(
        [np.inf, -np.inf],
        np.nan
    )

    invalid_rows = features.isna().any(axis=1)

    if invalid_rows.any():
        invalid_indexes = features.index[
            invalid_rows
        ].tolist()

        raise ValueError(
            "Invalid or missing behavioural values "
            f"found in session indexes: {invalid_indexes}. "
            "Clean or impute these values before prediction."
        )

    if not np.isfinite(features.to_numpy()).all():
        raise ValueError(
            "Behavioural features contain non-finite values."
        )

    return features

# =====================================================
# 3. NORMALISE ANOMALY SCORES
# =====================================================

def normalise_anomaly_scores(decision_scores):
    """
    Convert Isolation Forest decision scores into
    bounded anomaly scores between 0 and 1.

    These are anomaly indicators, not probabilities.
    """

    decision_scores = np.asarray(
        decision_scores,
        dtype=float
    )

    if not np.isfinite(decision_scores).all():
        raise ValueError(
            "Model produced non-finite decision scores."
        )

    anomaly_distance = np.maximum(
        0.0,
        -decision_scores
    )

    anomaly_scores = -np.expm1(
        -anomaly_distance
    )

    return np.clip(
        anomaly_scores,
        0.0,
        1.0
    )

# =====================================================
# 4. PREDICT ANOMALOUS BEHAVIOUR
# =====================================================

def predict_anomalies(data, model_path=MODEL_PATH):
    """
    Predict anomalous agent behaviour.

    Returns original session data with:
    - anomaly_label
    - anomaly_score
    """

    if isinstance(data, dict):
        results = pd.DataFrame([data])

    elif isinstance(data, pd.DataFrame):
        results = data.copy()

    else:
        raise TypeError(
            "Input must be a dictionary or pandas DataFrame."
        )

    features = prepare_features(results)

    model = load_model(model_path)

    predictions = np.asarray(
        model.predict(features)
    )

    if len(predictions) != len(features):
        raise ValueError(
            "Prediction count does not match input sessions."
        )

    if not np.isin(predictions, [-1, 1]).all():
        raise ValueError(
            "Unexpected Isolation Forest prediction values."
        )

    decision_scores = model.decision_function(
        features
    )

    anomaly_scores = normalise_anomaly_scores(
        decision_scores
    )

    results["anomaly_label"] = [
        "ANOMALY" if prediction == -1 else "NORMAL"
        for prediction in predictions
    ]

    results["anomaly_score"] = np.round(
        anomaly_scores,
        6
    )

    return results

# =====================================================
# 5. DISPLAY SUSPICIOUS AGENT SESSIONS
# =====================================================

def display_anomalous_sessions(results):
    """
    Display suspicious sessions and their behavioural
    characteristics for further investigation.
    """

    print("\nDETECTED ANOMALOUS SESSIONS")
    print("=" * 65)

    anomalies = results[
        results["anomaly_label"] == "ANOMALY"
    ].copy()

    if anomalies.empty:
        print("No anomalous sessions detected.")
        return

    investigation_columns = [
        "anomaly_label",
        "anomaly_score",
        "instruction_count",
        "action_count",
        "tool_use_count",
        "unique_tools",
        "repeated_action_ratio"
    ]

    # Display only columns available in the results.

    available_columns = [
        column
        for column in investigation_columns
        if column in anomalies.columns
    ]

    print(
        anomalies[available_columns].to_string(
            index=True
        )
    )

    print("\nINVESTIGATION SUMMARY")
    print("-" * 65)

    print(
        f"Suspicious sessions detected: {len(anomalies)}"
    )

    print(
        "Highest anomaly score: "
        f"{anomalies['anomaly_score'].max():.6f}"
    )

    print(
        "Average anomaly score: "
        f"{anomalies['anomaly_score'].mean():.6f}"
    )

    print(
        "\nThese sessions require behavioural investigation. "
        "An anomaly does not by itself establish malicious activity."
    )

# =====================================================
# 6. TEST ANOMALY PREDICTIONS
# =====================================================

def main():

    print("=" * 55)
    print("AGENTTRACE - ANOMALY DETECTION")
    print("=" * 55)

    data_path = (
        Path(__file__).resolve().parents[2]
        / "data"
        / "processed"
        / "features.csv"
    )

    if not data_path.exists():
        raise FileNotFoundError(
            f"Behavioural dataset not found: {data_path}"
        )

    print("\nLoading behavioural dataset...")

    data = pd.read_csv(data_path)

    print(
        f"Loaded {len(data)} behavioural sessions."
    )

    print("\nRunning anomaly detection...")

    results = predict_anomalies(data)

    print("\nANOMALY DETECTION RESULTS")
    print("=" * 55)

    print(
        results[
            ["anomaly_label", "anomaly_score"]
        ].head(10)
    )

    # Prediction summary.

    print("\nPREDICTION SUMMARY")
    print("-" * 55)

    print(
        results["anomaly_label"].value_counts()
    )

    # Anomaly score statistics.

    print("\nANOMALY SCORE SUMMARY")
    print("-" * 55)

    print(
        results["anomaly_score"].describe()
    )

    # Display suspicious sessions.

    display_anomalous_sessions(results)

    # Save prediction results.

    output_path = (
        data_path.parent / "predictions.csv"
    )

    results.to_csv(
        output_path,
        index=False
    )

    print(
        f"\nResults saved to: {output_path}"
    )

    print(
        "\nPrediction process completed successfully."
    )

# =====================================================
# 7. EXECUTION
# =====================================================

if __name__ == "__main__":
    main()