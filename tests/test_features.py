import pytest

from src.features.extract import extract_features


def sample_events():
    return [
        {
            "timestamp": "2026-11-15T10:00:00Z",
            "event_type": "instruction"
        },
        {
            "timestamp": "2026-11-15T10:00:10Z",
            "event_type": "tool_call",
            "action": "click",
            "tool": "browser"
        },
        {
            "timestamp": "2026-11-15T10:00:20Z",
            "event_type": "tool_call",
            "action": "click",
            "tool": "browser"
        },
        {
            "timestamp": "2026-11-15T10:00:25Z",
            "event_type": "human_instruction"
        },
        {
            "timestamp": "2026-11-15T10:00:35Z",
            "event_type": "action",
            "action": "submit",
            "tool": "python"
        }
    ]


def test_extract_features_returns_dictionary():
    result = extract_features(sample_events())

    assert isinstance(result, dict)


def test_event_counts():
    result = extract_features(sample_events())

    assert result["total_events"] == 5
    assert result["instruction_count"] == 2
    assert result["action_count"] == 3


def test_action_intervals():
    result = extract_features(sample_events())

    assert result["mean_action_interval"] == pytest.approx(12.5)
    assert result["action_interval_std"] == pytest.approx(3.535534)
    assert result["action_regularity"] == pytest.approx(0.282843,abs=0.000001)


def test_instruction_delay():
    result = extract_features(sample_events())

    assert result["mean_instruction_delay"] == pytest.approx(10)


def test_tool_usage():
    result = extract_features(sample_events())

    assert result["tool_use_count"] == 3
    assert result["unique_tools"] == 2


def test_repeated_actions():
    result = extract_features(sample_events())

    assert result["repeated_action_ratio"] == pytest.approx(1 / 3)


def test_action_rate():
    result = extract_features(sample_events())

    assert result["action_rate"] == pytest.approx(3 / 35)


def test_empty_activity_log():
    with pytest.raises(ValueError):
        extract_features([])


def test_missing_required_fields():
    events = [
        {
            "timestamp": "2026-11-15T10:00:00Z"
        }
    ]

    with pytest.raises(ValueError):
        extract_features(events)


def test_invalid_timestamps():
    events = [
        {
            "timestamp": "invalid-date",
            "event_type": "action"
        }
    ]

    with pytest.raises(ValueError):
        extract_features(events)