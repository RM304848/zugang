"""Shared login building block: mechanics only, never an app's permission rules."""

__version__ = "0.2.0"

from zugang.core import Identity, ModeError, StartupError, User, Zugang

__all__ = ["Identity", "ModeError", "StartupError", "User", "Zugang", "__version__"]
