"""
REWS - Unit Tests: Risk Scoring Engine & Decay
Verifies RS = min(100, sum(w_i)) and temporal decay of 10 pts per 30s.
"""

import time
import pytest
from rews.core.risk_scorer import RiskScorer


def test_risk_score_sum_and_capping():
    scorer = RiskScorer(warning_threshold=40, critical_threshold=70)
    pid = 4321

    indicators = [
        {"code": "I1", "name": "High Entropy", "weight": 40},
        {"code": "I2", "name": "Mass Modification", "weight": 25},
        {"code": "I3", "name": "Extension Changes", "weight": 20},
        {"code": "I6", "name": "Canary Touched", "weight": 40},
    ]

    # Total weights = 40 + 25 + 20 + 40 = 125 -> capped at 100
    score, severity, active = scorer.compute_score(pid, indicators)
    assert score == 100
    assert severity == "CRITICAL"
    assert len(active) == 4


def test_severity_thresholds():
    scorer = RiskScorer(warning_threshold=40, critical_threshold=70)

    # 1. Normal severity
    score, sev, _ = scorer.compute_score(101, [{"code": "I7", "weight": 10}])
    assert score == 10
    assert sev == "Normal"

    # 2. Warning severity
    score, sev, _ = scorer.compute_score(102, [{"code": "I1", "weight": 40}])
    assert score == 40
    assert sev == "WARNING"

    # 3. Critical severity
    score, sev, _ = scorer.compute_score(
        103, [{"code": "I1", "weight": 40}, {"code": "I6", "weight": 40}]
    )
    assert score == 80
    assert sev == "CRITICAL"


def test_temporal_score_decay():
    scorer = RiskScorer(decay_points=10, decay_interval=30.0)
    pid = 9999

    # Trigger score of 50
    scorer.compute_score(pid, [{"code": "I1", "weight": 40}, {"code": "I7", "weight": 10}])
    state = scorer.get_or_create_state(pid)
    assert state.current_score == 50

    # Advance virtual time by 30 seconds
    future_time = state.last_decay_time + 30.5
    new_score, subtracted = scorer.apply_decay(pid, current_time=future_time)
    assert new_score == 40
    assert subtracted == 10

    # Advance by another 60 seconds (two decay intervals: 2 * 10 = 20 pts)
    future_time_2 = state.last_decay_time + 61.0
    new_score_2, subtracted_2 = scorer.apply_decay(pid, current_time=future_time_2)
    assert new_score_2 == 20
    assert subtracted_2 == 20
