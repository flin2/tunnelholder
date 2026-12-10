"""TunnelHolder's configuration file format."""

from .load import load_config
from .model import Config
from .validate import duration_seconds

__all__ = ["Config", "duration_seconds", "load_config"]
