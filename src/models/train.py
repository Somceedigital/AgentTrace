
"""
AgentTrace - Anomaly Detection Training Module

Trains an Isolation Forest model to identify
unusual behavioural patterns in AI agents.

Features:
- Dataset validation
- Behavioural feature validation
- Missing-value handling
- Infinite-value handling
- Isolation Forest training
- Model persistence
"""

from pathlib import Path

import joblib
import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline

# =====================================================
# 1. PROJECT CONFIGURATION
# =====================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

DATA_PATH = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "features.csv"
)

MODEL_DIR = (
    PROJECT_ROOT
    / "src"
    / "models"
    / "saved"
)

MODEL_PATH = MODEL_DIR / "agenttrace_anomaly_model.joblib"

MIN_TRAINING_SESSIONS = 5

# =====================================================
# 2. EXPECTED BEHAVIOURAL FEATURES
# =====================================================

FEATURE_COLUMNS = [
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

# =====================================================
# 3. LOAD BEHAVIOURAL DATASET
# =====================================================

def load_dataset(path=DATA_PATH):

    path = Path(path)

    if not path.exists():
        raise FileNotFoundError(
            f"Dataset not found: {path}"
        )

    data = pd.read_csv(path)

    if data.empty:
        raise ValueError(
            "The behavioural dataset is empty."
        )

    if len(data) < MIN_TRAINING_SESSIONS:
        raise ValueError(
            f"Insufficient training sessions. "
            f"Available: {len(data)}. "
            f"Required: {MIN_TRAINING_SESSIONS}."
        )

    missing = [
        column
        for column in FEATURE_COLUMNS
        if column not in data.columns
    ]

    if missing:
        raise ValueError(
            f"Missing behavioural features: {missing}"
        )

    print(
        f"Dataset validation successful: "
        f"{len(data)} sessions."
    )

    return data

# =====================================================
# 4. PREPARE TRAINING FEATURES
# =====================================================

def prepare_features(data):

    if not isinstance(data, pd.DataFrame):
        raise TypeError(
            "Training data must be a pandas DataFrame."
        )

    if data.empty:
        raise ValueError(
            "Cannot prepare features from an empty dataset."
        )

    missing = [
        column
        for column in FEATURE_COLUMNS
        if column not in data.columns
    ]

    if missing:
        raise ValueError(
            f"Missing behavioural features: {missing}"
        )

    # Select features in their original training order.

    features = data[FEATURE_COLUMNS].copy()

    # Convert all behavioural values to numeric.

    features = features.apply(
        pd.to_numeric,
        errors="coerce"
    )

    # Replace infinite values with missing values.

    features = features.replace(
        [float("inf"), float("-inf")],
        float("nan")
    )

    # Reject features containing no usable observations.

    empty_columns = features.columns[
        features.isna().all()
    ].tolist()

    if empty_columns:
        raise ValueError(
            f"Features contain no valid observations: "
            f"{empty_columns}"
        )

    # Reject completely invalid behavioural sessions.

    invalid_rows = features.isna().all(axis=1)

    if invalid_rows.any():
        raise ValueError(
            f"Dataset contains {invalid_rows.sum()} "
            f"sessions with no valid behavioural features."
        )

    print(
        f"Prepared {len(features)} sessions "
        f"with {len(FEATURE_COLUMNS)} behavioural features."
    )

    return features

# =====================================================
# 5. BUILD ANOMALY DETECTION MODEL
# =====================================================

def build_model():

    model = Pipeline([

        (
            "imputer",
            SimpleImputer(
                strategy="median"
            )
        ),

        (
            "anomaly_detector",
            IsolationForest(
                n_estimators=200,
                contamination="auto",
                random_state=42,
                n_jobs=-1
            )
        )

    ])

    return model

# =====================================================
# 6. TRAIN ANOMALY DETECTION MODEL
# =====================================================

def train_model():

    print("\n" + "=" * 55)
    print("AGENTTRACE - MODEL TRAINING")
    print("=" * 55)

    print("\nLoading behavioural dataset...")

    data = load_dataset()

    print(
        f"Loaded {len(data)} behavioural sessions."
    )

    print("\nPreparing behavioural features...")

    features = prepare_features(data)

    print("\nBuilding Isolation Forest model...")

    model = build_model()

    print("\nTraining anomaly detection model...")

    model.fit(features)

    print("\nModel training completed successfully!")

    # Display training information.

    detector = model.named_steps["anomaly_detector"]

    print("\nTRAINING SUMMARY")
    print("-" * 40)

    print(
        f"Training sessions: {len(features)}"
    )

    print(
        f"Behavioural features: {len(FEATURE_COLUMNS)}"
    )

    print(
        f"Isolation Forest estimators: "
        f"{detector.n_estimators}"
    )

    print(
        f"Contamination setting: "
        f"{detector.contamination}"
    )

    return model

# =====================================================
# 7. SAVE TRAINED MODEL
# =====================================================

def save_model(model, path=MODEL_PATH):

    path = Path(path)

    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    joblib.dump(
        model,
        path
    )

    if not path.exists():
        raise IOError(
            "Model could not be saved successfully."
        )

    print("\nMODEL SAVED SUCCESSFULLY")
    print("-" * 40)

    print(f"Location: {path}")

    return path

# =====================================================
# 8. MAIN EXECUTION
# =====================================================

def main():

    model = train_model()

    save_model(model)

    print("\n" + "=" * 55)
    print("AGENTTRACE MODEL TRAINING COMPLETED")
    print("=" * 55)

if __name__ == "__main__":
    main()