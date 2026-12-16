import pytest

from app.detectors import detection_engine


@pytest.fixture
def test_config(monkeypatch):
    monkeypatch.setattr(
        detection_engine,
        "load_config",
        lambda: {
            "thresholds": {
                "modifications": 3,
                "renames": 2,
                "entropy": 7.2,
                "cpu_percent": 80.0,
                "unknown_process": 1
            }
        }
    )


@pytest.mark.parametrize(
    "signal, expected_score",
    [
        ({"modifications": 3}, 40),
        ({"renames": 2}, 30),
        ({"entropy": 7.2}, 25),
        ({"cpu_spike": 80.0}, 15),
        ({"unknown_process": 1}, 10),
    ]
)
def test_individual_detection_signals(
    test_config, signal, expected_score
):
    assert (
        detection_engine.calculate_threat_score(**signal)
        == expected_score
    )


def test_no_signals_returns_zero(test_config):
    assert detection_engine.calculate_threat_score() == 0


def test_values_below_threshold_return_zero(test_config):
    score = detection_engine.calculate_threat_score(
        modifications=2,
        renames=1,
        entropy=7.1,
        cpu_spike=79.9,
        unknown_process=0
    )
    assert score == 0


def test_combined_signals(test_config):
    score = detection_engine.calculate_threat_score(
        modifications=3,
        renames=2,
        entropy=7.2
    )
    assert score == 95


def test_maximum_score_is_capped_at_100(test_config):
    score = detection_engine.calculate_threat_score(
        modifications=3,
        renames=2,
        entropy=7.2,
        cpu_spike=80,
        unknown_process=1
    )
    assert score == 100


@pytest.mark.parametrize(
    "score, expected_level",
    [
        (0, "NORMAL"),
        (39, "NORMAL"),
        (40, "WARNING"),
        (69, "WARNING"),
        (70, "CRITICAL"),
        (100, "CRITICAL"),
    ]
)
def test_threat_level_boundaries(score, expected_level):
    assert detection_engine.threat_level(score) == expected_level