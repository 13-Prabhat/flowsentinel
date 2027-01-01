"""Modular CLI subcommand handlers for FlowSentinel.

Reference: FlowSentinel SRS v1.0 Section 5.9 (FR-CLI-01..07) & Section 6.1.
"""

from __future__ import annotations

from flowsentinel.commands.capture_cmd import run_capture
from flowsentinel.commands.config_cmd import run_config_validate
from flowsentinel.commands.ml_cmd import run_evaluate_cmd, run_train_cmd
from flowsentinel.commands.serve_cmd import run_serve

__all__ = [
    "run_capture",
    "run_config_validate",
    "run_evaluate_cmd",
    "run_serve",
    "run_train_cmd",
]
