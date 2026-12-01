"""Passwords (argon2) and the growing wait after wrong attempts."""

from __future__ import annotations

import math
import threading

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

MIN_LENGTH = 8
_hasher = PasswordHasher()
# Checked even for unknown names, so the answer time does not tell which names exist.
_DUMMY = _hasher.hash("dummy-password-for-timing")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify(password: str, stored: str | None) -> bool:
    try:
        return _hasher.verify(stored or _DUMMY, password) and stored is not None
    except (VerificationError, InvalidHashError):
        return False


class Throttle:
    """1, 2, 4 ... up to 300 seconds per name, in memory. Unknown names count too."""

    MAX_WAIT = 300
    MAX_NAMES = 1000

    def __init__(self, clock) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[int, float]] = {}

    @staticmethod
    def _key(name: str) -> str:
        return name.strip().casefold()

    def wait(self, name: str) -> int:
        with self._lock:
            entry = self._entries.get(self._key(name))
        if entry is None:
            return 0
        return max(0, math.ceil(entry[1] - self._clock()))

    def fail(self, name: str) -> None:
        now = self._clock()
        with self._lock:
            if len(self._entries) >= self.MAX_NAMES:
                self._entries = {k: v for k, v in self._entries.items() if v[1] > now}
                if len(self._entries) >= self.MAX_NAMES:
                    self._entries.clear()
            count = self._entries.get(self._key(name), (0, 0.0))[0] + 1
            self._entries[self._key(name)] = (count, now + min(2 ** (count - 1), self.MAX_WAIT))

    def ok(self, name: str) -> None:
        with self._lock:
            self._entries.pop(self._key(name), None)
