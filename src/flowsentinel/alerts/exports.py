from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Final, TextIO

from flowsentinel.detectors.base import Alert

ECS_VERSION: Final[str] = "8.11.0"
SEVERITY_TO_NUMERIC: Final[dict[str, int]] = {
    "low": 21,
    "medium": 47,
    "high": 73,
    "critical": 99,
}


def alert_to_ecs(alert: Alert) -> dict[str, Any]:
    """Map a FlowSentinel Alert instance to an Elastic Common Schema (ECS) document (FR-ALR-07)."""
    sev_lower = alert.severity.lower()
    ecs_severity = SEVERITY_TO_NUMERIC.get(sev_lower, 47)
    doc: dict[str, Any] = {
        "@timestamp": alert.timestamp,
        "ecs": {"version": ECS_VERSION},
        "event": {
            "kind": "alert",
            "category": ["intrusion_detection", "network"],
            "type": ["indicator"],
            "action": alert.type,
            "severity": ecs_severity,
            "module": "flowsentinel",
            "dataset": "flowsentinel.alerts",
            "reason": "; ".join(alert.reasons) if alert.reasons else alert.type,
        },
        "source": {
            "ip": alert.src_ip,
        },
        "destination": {
            "ip": alert.dst_ip,
        },
        "rule": {
            "name": alert.type,
            "category": alert.detector,
            "version": alert.model_version or "rules_v1",
        },
        "flowsentinel": {
            "alert_id": alert.id,
            "severity_label": sev_lower,
            "detector": alert.detector,
            "score": alert.score,
            "flow_id": alert.flow_id,
            "reasons": list(alert.reasons),
            "suppressed_count": alert.suppressed_count,
            "model_version": alert.model_version,
        },
    }
    if alert.dst_port is not None:
        doc["destination"]["port"] = int(alert.dst_port)
    if alert.protocol:
        doc["network"] = {"transport": alert.protocol.lower()}
    return doc


def export_ecs_jsonl(
    alerts: Iterable[Alert],
    target: str | Path | TextIO,
) -> int:
    """Export alerts as UTF-8 JSON Lines mapped to Elastic Common Schema (FR-ALR-07, NFR-PRT-05)."""
    lines = [json.dumps(alert_to_ecs(a), ensure_ascii=False) + "\n" for a in alerts]
    if isinstance(target, (str, Path)):
        path = Path(target)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as fh:
            fh.writelines(lines)
    else:
        target.writelines(lines)
    return len(lines)
