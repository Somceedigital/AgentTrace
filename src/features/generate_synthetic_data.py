"""
AgentTrace - Synthetic Event Data Generator

Generates reproducible synthetic agent activity sessions,
extracts behavioural features, and saves fresh datasets.
"""

import json
import random
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd

from src.features.extract import extract_features


# --------------------------------------------------
# 1. Project paths
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[2]

DATA_DIR = PROJECT_ROOT / "data" / "processed"

RAW_EVENTS_PATH = DATA_DIR / "synthetic_events.jsonl"
FEATURES_PATH = DATA_DIR / "features.csv"
LABELS_PATH = DATA_DIR / "synthetic_labels.csv"


# --------------------------------------------------
# 2. Configuration
# --------------------------------------------------

RANDOM_SEED = 42

NORMAL_SESSIONS = 45
SUSPICIOUS_SESSIONS = 15

random.seed(RANDOM_SEED)


# --------------------------------------------------
# 3. Event definitions
# --------------------------------------------------

TOOLS = [
    "browser",
    "python",
    "file_reader",
    "search",
    "database",
]

NORMAL_ACTIONS = [
    "search_information",
    "read_document",
    "analyze_data",
    "summarize_results",
    "prepare_response",
    "verify_information",
]

SUSPICIOUS_ACTIONS = [
    "repeat_tool_execution",
    "rapid_tool_call",
    "execute_repeated_command",
    "access_multiple_resources",
]


# --------------------------------------------------
# 4. Generate one session
# --------------------------------------------------

def generate_session(
    session_id: str,
    suspicious: bool,
) -> list[dict]:

    events = []

    current_time = datetime.now(
        timezone.utc
    ) - timedelta(days=random.randint(1, 30))

    # --------------------------------------------------
    # Select a behavioural profile
    # --------------------------------------------------

    if suspicious:

        profile = random.choice([
            "rapid",
            "repetitive",
            "resource_probing",
            "mixed",
        ])

        action_count = random.randint(12, 40)

        repeat_probability = random.uniform(
            0.45,
            0.90,
        )

        tool_probability = random.uniform(
            0.65,
            0.90,
        )

        instruction_every = random.choice([
            3,
            4,
            5,
        ])

    else:

        profile = random.choice([
            "steady",
            "bursty",
            "long_workflow",
            "tool_heavy",
        ])

        action_count = random.randint(6, 28)

        repeat_probability = random.uniform(
            0.10,
            0.45,
        )

        tool_probability = random.uniform(
            0.45,
            0.80,
        )

        instruction_every = random.choice([
            4,
            5,
            6,
            8,
        ])

    # --------------------------------------------------
    # Initial instruction
    # --------------------------------------------------

    events.append({
        "session_id": session_id,
        "timestamp": current_time.isoformat(),
        "event_type": "human_instruction",
        "action": "initial_user_request",
        "tool": None,
    })

    previous_action = None

    # --------------------------------------------------
    # Generate actions
    # --------------------------------------------------

    for index in range(action_count):

        # ----------------------------------------------
        # Choose action timing
        # ----------------------------------------------

        if profile == "steady":

            gap = random.uniform(
                2.0,
                12.0,
            )

        elif profile == "bursty":

            if random.random() < 0.25:
                gap = random.uniform(
                    0.10,
                    1.20,
                )
            else:
                gap = random.uniform(
                    2.0,
                    10.0,
                )

        elif profile == "long_workflow":

            gap = random.uniform(
                5.0,
                25.0,
            )

        elif profile == "tool_heavy":

            gap = random.uniform(
                1.0,
                8.0,
            )

        elif profile == "rapid":

            gap = random.uniform(
                0.03,
                0.50,
            )

        elif profile == "repetitive":

            gap = random.uniform(
                0.30,
                4.0,
            )

        elif profile == "resource_probing":

            gap = random.uniform(
                0.10,
                3.0,
            )

        else:  # mixed suspicious behaviour

            if random.random() < 0.40:
                gap = random.uniform(
                    0.05,
                    0.60,
                )
            else:
                gap = random.uniform(
                    1.0,
                    7.0,
                )

        current_time += timedelta(
            seconds=gap
        )

        # ----------------------------------------------
        # Add follow-up instructions
        # ----------------------------------------------

        if (
            index > 0
            and index % instruction_every == 0
        ):

            if suspicious:
                instruction_gap = random.uniform(
                    0.01,
                    0.50,
                )
            else:
                instruction_gap = random.uniform(
                    0.50,
                    6.0,
                )

            current_time += timedelta(
                seconds=instruction_gap
            )

            events.append({
                "session_id": session_id,
                "timestamp": current_time.isoformat(),
                "event_type": "instruction",
                "action": "follow_up_instruction",
                "tool": None,
            })

        # ----------------------------------------------
        # Choose action description
        # ----------------------------------------------

        if (
            previous_action is not None
            and random.random() < repeat_probability
        ):

            action = previous_action

        else:

            if suspicious:
                action = random.choice(
                    SUSPICIOUS_ACTIONS
                )
            else:
                action = random.choice(
                    NORMAL_ACTIONS
                )

        previous_action = action

        # ----------------------------------------------
        # Choose event type and tool
        # ----------------------------------------------

        if random.random() < tool_probability:

            event_type = "tool_call"

            if profile == "resource_probing":

                # Suspicious sessions may explore
                # a wider range of tools.
                tool = random.choice(
                    TOOLS
                )

            elif suspicious:

                tool = random.choice(
                    TOOLS
                )

            else:

                # Normal sessions can also use
                # different tools.
                tool = random.choice(
                    TOOLS
                )

        else:

            event_type = "action"
            tool = None

        events.append({
            "session_id": session_id,
            "timestamp": current_time.isoformat(),
            "event_type": event_type,
            "action": action,
            "tool": tool,
        })

    return events

# --------------------------------------------------
# 5. Generate complete dataset
# --------------------------------------------------

def generate_dataset():

    DATA_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    all_events = []
    feature_rows = []
    label_rows = []

    # ----------------------------------------------
    # Normal sessions
    # ----------------------------------------------

    for index in range(
        1,
        NORMAL_SESSIONS + 1,
    ):

        session_id = (
            f"SESSION_{index:03d}"
        )

        events = generate_session(
            session_id=session_id,
            suspicious=False,
        )

        all_events.extend(events)

        features = extract_features(
            events
        )

        features["session_id"] = (
            session_id
        )

        feature_rows.append(
            features
        )

        label_rows.append({
            "session_id": session_id,
            "ground_truth": "NORMAL",
        })

    # ----------------------------------------------
    # Suspicious sessions
    # ----------------------------------------------

    for index in range(
        NORMAL_SESSIONS + 1,
        NORMAL_SESSIONS
        + SUSPICIOUS_SESSIONS
        + 1,
    ):

        session_id = (
            f"SESSION_{index:03d}"
        )

        events = generate_session(
            session_id=session_id,
            suspicious=True,
        )

        all_events.extend(events)

        features = extract_features(
            events
        )

        features["session_id"] = (
            session_id
        )

        feature_rows.append(
            features
        )

        label_rows.append({
            "session_id": session_id,
            "ground_truth": "SUSPICIOUS",
        })

    # ----------------------------------------------
    # Save raw event log
    # ----------------------------------------------

    with open(
        RAW_EVENTS_PATH,
        "w",
        encoding="utf-8",
    ) as file:

        for event in all_events:

            file.write(
                json.dumps(event)
                + "\n"
            )

    # ----------------------------------------------
    # Save fresh feature dataset
    # ----------------------------------------------

    features_df = pd.DataFrame(
        feature_rows
    )

    # Put session_id first.
    columns = [
        "session_id",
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

    features_df = features_df[
        columns
    ]

    # Back up the previous feature dataset.
    if FEATURES_PATH.exists():

        backup_path = (
            DATA_DIR
            / "features_previous.csv"
        )

        shutil.copy2(
            FEATURES_PATH,
            backup_path,
        )

        print(
            "Previous features backed up to:",
            backup_path,
        )

    features_df.to_csv(
        FEATURES_PATH,
        index=False,
    )

    # ----------------------------------------------
    # Save ground-truth labels separately
    # ----------------------------------------------

    labels_df = pd.DataFrame(
        label_rows
    )

    labels_df.to_csv(
        LABELS_PATH,
        index=False,
    )

    # ----------------------------------------------
    # Display summary
    # ----------------------------------------------

    print("\n" + "=" * 60)
    print("AGENTTRACE SYNTHETIC DATA GENERATION")
    print("=" * 60)

    print(
        "Total sessions:",
        len(features_df),
    )

    print(
        "Normal sessions:",
        NORMAL_SESSIONS,
    )

    print(
        "Suspicious sessions:",
        SUSPICIOUS_SESSIONS,
    )

    print(
        "Total raw events:",
        len(all_events),
    )

    print(
        "\nRaw events saved to:",
        RAW_EVENTS_PATH,
    )

    print(
        "Features saved to:",
        FEATURES_PATH,
    )

    print(
        "Labels saved to:",
        LABELS_PATH,
    )

    print("\nFeature dataset preview:")
    print(
        features_df.head().to_string(
            index=False
        )
    )

    print("\nGeneration completed successfully.")


# --------------------------------------------------
# 6. Entry point
# --------------------------------------------------

if __name__ == "__main__":

    generate_dataset()