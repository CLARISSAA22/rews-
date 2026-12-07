"""
REWS - Risk Scoring Engine & Score Decay Manager
Implements RS = min(100, sum(w_i * triggered_i)) with 10 pts / 30s score decay.
"""

import logging
import time
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("rews.scorer")


class ProcessScoreState:
    """Tracks current risk score, active indicators, and decay history for a PID."""

    def __init__(self, pid: int):
        self.pid = pid
        self.current_score: int = 0
        self.severity: str = "Normal"
        self.active_indicators: List[Dict[str, Any]] = []
        self.last_activity_time: float = time.time()
        self.last_decay_time: float = time.time()
        self.total_decay_applied: int = 0


class RiskScorer:
    """Calculates risk scores, applies temporal decay, and maps severity levels."""

    def __init__(
        self,
        warning_threshold: int = 40,
        critical_threshold: int = 70,
        decay_points: int = 10,
        decay_interval: float = 30.0,
    ):
        self.warning_threshold = warning_threshold
        self.critical_threshold = critical_threshold
        self.decay_points = decay_points
        self.decay_interval = decay_interval
        self._states: Dict[int, ProcessScoreState] = {}

    def get_or_create_state(self, pid: int) -> ProcessScoreState:
        if pid not in self._states:
            self._states[pid] = ProcessScoreState(pid)
        return self._states[pid]

    def compute_score(
        self, pid: int, triggered_indicators: List[Dict[str, Any]]
    ) -> Tuple[int, str, List[Dict[str, Any]]]:
        """
        Compute risk score from currently triggered indicators:
        Risk Score = min(100, sum of weights)
        Returns (score, severity, active_indicators).
        """
        state = self.get_or_create_state(pid)
        now = time.time()

        if triggered_indicators:
            total_weight = sum(ind["weight"] for ind in triggered_indicators)
            raw_score = min(100, max(0, total_weight))
            state.current_score = raw_score
            state.active_indicators = triggered_indicators
            state.last_activity_time = now
            state.last_decay_time = now
        else:
            # If no indicators are active right now, apply decay if time elapsed
            self.apply_decay(pid, current_time=now)

        # Map to severity
        if state.current_score >= self.critical_threshold:
            state.severity = "CRITICAL"
        elif state.current_score >= self.warning_threshold:
            state.severity = "WARNING"
        else:
            state.severity = "Normal"

        return state.current_score, state.severity, state.active_indicators

    def apply_decay(
        self, pid: int, current_time: Optional[float] = None
    ) -> Tuple[int, int]:
        """
        Apply temporal decay of 10 points per 30 seconds of inactivity.
        Returns (new_score, decay_subtracted).
        """
        if pid not in self._states:
            return 0, 0

        state = self._states[pid]
        now = current_time or time.time()

        if state.current_score <= 0:
            state.current_score = 0
            state.severity = "Normal"
            state.active_indicators = []
            return 0, 0

        elapsed = now - state.last_decay_time
        decay_steps = int(elapsed // self.decay_interval)

        if decay_steps > 0:
            points_to_subtract = decay_steps * self.decay_points
            old_score = state.current_score
            state.current_score = max(0, state.current_score - points_to_subtract)
            state.last_decay_time += decay_steps * self.decay_interval
            subtracted = old_score - state.current_score
            state.total_decay_applied += subtracted

            if state.current_score < self.warning_threshold:
                state.severity = "Normal"
            elif state.current_score < self.critical_threshold:
                state.severity = "WARNING"

            if state.current_score == 0:
                state.active_indicators = []

            return state.current_score, subtracted

        return state.current_score, 0

    def reset_process_score(self, pid: int) -> None:
        """Explicitly reset a process score after administrative action."""
        if pid in self._states:
            state = self._states[pid]
            state.current_score = 0
            state.severity = "Normal"
            state.active_indicators = []
            state.last_decay_time = time.time()
