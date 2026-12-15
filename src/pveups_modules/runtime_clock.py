"""One controller clock provider for decision, transport and durable evidence.

Production uses system time dynamically. Test injection is process-local and
not a configuration or web input. Monotonic values never cross machines;
wall time is used for persisted timestamps and receiver wire expiry.
"""
import time


class RuntimeClock:
    def __init__(self, *, wall=None, monotonic=None, sleep=None):
        self._wall = wall
        self._mono = monotonic
        self._sleep = sleep

    def wall(self):
        return (self._wall if self._wall is not None else time.time)()

    def monotonic(self):
        return (self._mono if self._mono is not None else time.monotonic)()

    def sleep(self, seconds):
        return (self._sleep if self._sleep is not None else time.sleep)(seconds)


RUNTIME_CLOCK = RuntimeClock()


def runtime_wall():
    return RUNTIME_CLOCK.wall()


def runtime_monotonic():
    return RUNTIME_CLOCK.monotonic()


def runtime_sleep(seconds):
    return RUNTIME_CLOCK.sleep(seconds)
