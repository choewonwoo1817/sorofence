"""Public runtime configuration and compatibility with existing deployments."""
import os


def setting(name: str, default: str = "") -> str:
    return os.getenv(f"SOROFENCE_{name}") or os.getenv(f"ORBITGUARD_{name}") or default
