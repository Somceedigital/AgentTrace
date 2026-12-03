"""
AgentTrace - Behavioural Feature Extraction

Extracts measurable behavioural features from AI-agent activity logs.
"""

import numpy as np
import pandas as pd


INSTRUCTION_EVENTS = {
    "instruction",
    "human_instruction",
    "user_message",
}

ACTION_EVENTS = {
    "action",
    "tool_call",
    "tool_use",
    "browser_action",
}

TOOL_INVOCATION_EVENTS = {
    "tool_call",
    "tool_use",
}


def extract_features(events: list[dict]) -> dict:
    """
    Extract behavioural features from a single activity session.

    Expected event fields:
        timestamp: Event date/time
        event_type: Type of event
        action: Action description (optional)
        tool: Tool used (optional)

    Returns:
        Dictionary containing 11 behavioural features.
    """

    if not events:
        raise ValueError("Activity log cannot be empty.")

    df = pd.DataFrame(events)

    # --------------------------------------------------
    # 1. Validate required fields
    # --------------------------------------------------

    required = {"timestamp", "event_type"}
    missing = required - set(df.columns)

    if missing:
        raise ValueError(
            f"Missing required fields: {missing}"
        )

    # --------------------------------------------------
    # 2. Normalize timestamps
    # --------------------------------------------------

    df["timestamp"] = pd.to_datetime(
        df["timestamp"],
        utc=True,
        errors="coerce",
    )

    # Remove events with invalid timestamps.
    df = df.dropna(subset=["timestamp"]).copy()

    # Sort events chronologically.
    df = df.sort_values(
        "timestamp",
        kind="stable",
    ).reset_index(drop=True)

    if df.empty:
        raise ValueError(
            "No valid timestamps found."
        )

    # --------------------------------------------------
    # 3. Normalize event types
    # --------------------------------------------------

    df["event_type"] = (
        df["event_type"]
        .fillna("")
        .astype(str)
        .str.strip()
        .str.lower()
    )

    # --------------------------------------------------
    # 4. Identify instructions and actions
    # --------------------------------------------------

    instructions = df[
        df["event_type"].isin(INSTRUCTION_EVENTS)
    ].copy()

    actions = df[
        df["event_type"].isin(ACTION_EVENTS)
    ].copy()

    # --------------------------------------------------
    # 5. Calculate intervals between actions
    # --------------------------------------------------

    intervals = (
        actions["timestamp"]
        .diff()
        .dt.total_seconds()
        .dropna()
    )

    mean_interval = (
        float(intervals.mean())
        if not intervals.empty
        else 0.0
    )

    # Use sample standard deviation.
    interval_std = (
        float(intervals.std())
        if len(intervals) > 1
        else 0.0
    )

    # Coefficient of variation.
    regularity = (
        interval_std / mean_interval
        if mean_interval > 0
        else 0.0
    )

    # --------------------------------------------------
    # 6. Calculate repeated action ratio
    # --------------------------------------------------

    if "action" in actions.columns:

        action_labels = (
            actions["action"]
            .astype("string")
            .str.strip()
        )

        # Exclude missing and blank action descriptions.
        valid_action_labels = action_labels[
            action_labels.notna()
            & action_labels.ne("")
        ]

        valid_action_count = len(
            valid_action_labels
        )

        if valid_action_count > 0:

            unique_action_count = (
                valid_action_labels.nunique()
            )

            repeated_ratio = (
                1
                - unique_action_count
                / valid_action_count
            )

        else:
            repeated_ratio = 0.0

    else:
        repeated_ratio = 0.0

    # --------------------------------------------------
    # 7. Calculate tool usage
    # --------------------------------------------------

    # Count tool invocation events by event type.
    # Missing tool names do not reduce this count.
    explicit_tool_events = (
        actions["event_type"]
        .isin(TOOL_INVOCATION_EVENTS)
    )

    if "tool" in actions.columns:
        identified_tool_events = (
            actions["tool"]
            .astype("string")
            .str.strip()
            .notna()
            &
            actions["tool"]
            .astype("string")
            .str.strip()
            .ne("")
        )
    else:
        identified_tool_events = pd.Series(
            False,
            index=actions.index,
        )

    tool_use_count = int(
        (
            explicit_tool_events
            | identified_tool_events
        ).sum()
    )

    # Count distinct identified tool names.
    if "tool" in actions.columns:

        tool_names = (
            actions["tool"]
            .astype("string")
            .str.strip()
        )

        valid_tool_names = tool_names[
            tool_names.notna()
            & tool_names.ne("")
        ]

        tool_count = int(
            valid_tool_names.nunique()
        )

    else:
        tool_count = 0

    # --------------------------------------------------
    # 8. Calculate instruction-to-action delay
    # --------------------------------------------------

    instruction_delays = []

    action_timestamps = (
        actions["timestamp"].tolist()
    )

    for instruction_time in instructions[
        "timestamp"
    ]:

        next_action_times = [
            action_time
            for action_time in action_timestamps
            if action_time >= instruction_time
        ]

        if next_action_times:

            next_action_time = (
                next_action_times[0]
            )

            delay = (
                next_action_time
                - instruction_time
            ).total_seconds()

            instruction_delays.append(
                delay
            )

    mean_instruction_delay = (
        float(np.mean(instruction_delays))
        if instruction_delays
        else 0.0
    )

    # --------------------------------------------------
    # 9. Calculate action rate
    # --------------------------------------------------

    duration = (
        df["timestamp"].max()
        - df["timestamp"].min()
    ).total_seconds()

    action_rate = (
        len(actions) / duration
        if duration > 0
        else 0.0
    )

    # --------------------------------------------------
    # 10. Build feature dictionary
    # --------------------------------------------------

    features = {
        "total_events": int(len(df)),

        "instruction_count": int(
            len(instructions)
        ),

        "action_count": int(
            len(actions)
        ),

        "mean_action_interval": float(
            mean_interval
        ),

        "action_interval_std": float(
            interval_std
        ),

        "action_regularity": float(
            regularity
        ),

        "mean_instruction_delay": float(
            mean_instruction_delay
        ),

        "action_rate": float(
            action_rate
        ),

        "tool_use_count": int(
            tool_use_count
        ),

        "unique_tools": int(
            tool_count
        ),

        "repeated_action_ratio": float(
            repeated_ratio
        ),
    }

    # --------------------------------------------------
    # 11. Ensure all feature values are finite
    # --------------------------------------------------

    for feature_name, value in features.items():

        if not np.isfinite(value):

            features[feature_name] = 0.0

    return features


if __name__ == "__main__":

    print(
        "AgentTrace Feature Extraction Module Ready."
    )