from __future__ import annotations
import time
from typing import Callable

class CircuitBreaker:
    def __init__(self, failure_threshold: int = 5, recovery_time: float = 30.0):
        self.failure_threshold = failure_threshold
        self.recovery_time = recovery_time
        self.failures = 0
        self.opened_at: float | None = None

    @property
    def is_open(self) -> bool:
        if self.opened_at is None:
            return False
        if time.time() - self.opened_at > self.recovery_time:
            self.failures = 0
            self.opened_at = None
            return False
        return True

    def call(self, func: Callable, *args, **kwargs):
        if self.is_open:
            raise RuntimeError("Circuit open")
        try:
            return func(*args, **kwargs)
        except Exception:
            self.failures += 1
            if self.failures >= self.failure_threshold:
                self.opened_at = time.time()
            raise
