from __future__ import annotations

import copy
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

# Built-in configuration defaults according to Appendix B
DEFAULT_CONFIG: dict[str, Any] = {
    "capture": {
        "interface": None,
        "bpf_filter": "ip",
    },
    "flows": {
        "idle_timeout_s": 60.0,
        "active_timeout_s": 120.0,
        "max_active_flows": 100_000,
    },
    "features": {
        "host_window_s": 10.0,
    },
    "detectors": {
        "cooldown_s": 60.0,
        "port_scan": {
            "enabled": True,
            "min_unique_ports": 50,
            "window_s": 10.0,
            "min_entropy_bits": 4.0,
        },
        "syn_flood": {
            "enabled": True,
            "syn_rate_per_s": 200.0,
            "max_completion_ratio": 0.10,
        },
        "brute_force": {
            "enabled": True,
            "ports": [21, 22, 23, 3389],
            "min_connections": 20,
            "window_s": 60.0,
        },
        "host_sweep": {
            "enabled": True,
            "min_unique_hosts": 20,
            "window_s": 10.0,
        },
    },
    "ml": {
        "enabled": False,
        "model_path": "models/rf_v1.joblib",
        "threshold": 0.80,
        "explain_top_k": 5,
    },
    "alerts": {
        "database": "flowsentinel.db",
        "retention_days": 30,
    },
    "api": {
        "host": "127.0.0.1",
        "port": 8000,
        "token": None,
    },
    "logging": {
        "level": "INFO",
        "json": False,
    },
}

# Validation constraints: (path, min_val, max_val)
VALIDATION_RANGES: dict[str, tuple[float | int, float | int]] = {
    "flows.idle_timeout_s": (1.0, 3600.0),
    "flows.active_timeout_s": (1.0, 86400.0),
    "flows.max_active_flows": (100, 10_000_000),
    "features.host_window_s": (1.0, 3600.0),
    "detectors.cooldown_s": (1.0, 86400.0),
    "detectors.port_scan.min_unique_ports": (1, 65535),
    "detectors.port_scan.min_entropy_bits": (0.0, 16.0),
    "detectors.syn_flood.syn_rate_per_s": (1.0, 100_000.0),
    "detectors.syn_flood.max_completion_ratio": (0.0, 1.0),
    "detectors.brute_force.min_connections": (1, 100_000),
    "detectors.host_sweep.min_unique_hosts": (1, 100_000),
    "ml.threshold": (0.0, 1.0),
    "ml.explain_top_k": (1, 50),
    "alerts.retention_days": (1, 3650),
    "api.port": (1, 65535),
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge override dictionary into base dictionary."""
    result = copy.deepcopy(base)
    for key, val in override.items():
        if isinstance(val, dict) and key in result and isinstance(result[key], dict):
            result[key] = _deep_merge(result[key], val)
        else:
            result[key] = copy.deepcopy(val)
    return result


def _get_nested(d: dict[str, Any], key_path: str) -> Any:
    parts = key_path.split(".")
    curr = d
    for p in parts:
        if isinstance(curr, dict) and p in curr:
            curr = curr[p]
        else:
            return None
    return curr


def validate_config(config_dict: dict[str, Any]) -> list[str]:
    """Validate configuration values against allowed ranges (FR-CFG-03)."""
    errors: list[str] = []
    for key_path, (min_val, max_val) in VALIDATION_RANGES.items():
        val = _get_nested(config_dict, key_path)
        if val is not None and isinstance(val, (int, float)):
            if not (min_val <= val <= max_val):
                errors.append(
                    f"Configuration key '{key_path}' value {val} is outside allowed range "
                    f"[{min_val}, {max_val}]."
                )
    return errors


@dataclass
class FlowSentinelConfig:
    """Strongly typed container for FlowSentinel configuration."""

    raw: dict[str, Any] = field(default_factory=lambda: copy.deepcopy(DEFAULT_CONFIG))

    def get(self, key_path: str, default: Any = None) -> Any:
        val = _get_nested(self.raw, key_path)
        return val if val is not None else default


def load_config(
    config_file: str | Path | None = None,
    cli_overrides: dict[str, Any] | None = None,
) -> FlowSentinelConfig:
    """Load configuration with precedence: CLI flags > Env vars > File > Defaults (FR-CFG-02).

    Parses YAML using safe_load only (FR-CFG-04, NFR-SEC-01).
    """
    config_dict = copy.deepcopy(DEFAULT_CONFIG)

    # 1. Load YAML file (FR-CFG-01, FR-CFG-04)
    if config_file:
        path = Path(config_file)
        if not path.is_file():
            raise FileNotFoundError(f"Configuration file not found: {config_file}")
        with path.open("r", encoding="utf-8") as f:
            file_cfg = yaml.safe_load(f) or {}
            if not isinstance(file_cfg, dict):
                raise ValueError(f"Configuration file must define a mapping, got {type(file_cfg)}")
            config_dict = _deep_merge(config_dict, file_cfg)

    # 2. Environment variable overrides (FLOWSENTINEL_<SECTION>_<KEY>)
    prefix = "FLOWSENTINEL_"
    for env_k, env_v in os.environ.items():
        if env_k.startswith(prefix):
            parts = env_k[len(prefix) :].lower().split("_")
            if len(parts) == 2:
                sec, key = parts
                if sec in config_dict and key in config_dict[sec]:
                    orig_val = config_dict[sec][key]
                    if isinstance(orig_val, bool):
                        config_dict[sec][key] = env_v.lower() in ("true", "1", "yes")
                    elif isinstance(orig_val, int):
                        config_dict[sec][key] = int(env_v)
                    elif isinstance(orig_val, float):
                        config_dict[sec][key] = float(env_v)
                    else:
                        config_dict[sec][key] = env_v

    # 3. CLI flag overrides (highest precedence)
    if cli_overrides:
        config_dict = _deep_merge(config_dict, cli_overrides)

    # Validate configuration (FR-CFG-03)
    errors = validate_config(config_dict)
    if errors:
        raise ValueError("\n".join(errors))

    return FlowSentinelConfig(raw=config_dict)
