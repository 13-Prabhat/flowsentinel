"""End-to-end packet -> flow -> feature -> detector -> explainer -> alert pipeline.
Reference: FlowSentinel SRS v1.0 Section 4.1 (Logical Architecture),
Section 4.4 (Data Flow), Section 5.5-5.8, and Section 8.2 (NFR-REL-04).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from flowsentinel.alerts.dedup import AlertDeduplicator
from flowsentinel.alerts.store import AlertStore
from flowsentinel.detectors.base import Alert
from flowsentinel.detectors.hybrid import HybridDetector
from flowsentinel.detectors.ml.model import SafeModelArtifact
from flowsentinel.detectors.rules.brute_force import BruteForceDetector
from flowsentinel.detectors.rules.host_sweep import HostSweepDetector
from flowsentinel.detectors.rules.port_scan import PortScanDetector
from flowsentinel.detectors.rules.syn_flood import SynFloodDetector
from flowsentinel.drift import PSIDriftDetector
from flowsentinel.explain.engine import ExplainerEngine
from flowsentinel.features.flow import FlowFeatures, extract_flow_features
from flowsentinel.features.window import HostWindowFeatures, HostWindowManager
from flowsentinel.flows.record import FlowRecord
from flowsentinel.flows.table import FlowTable
from flowsentinel.monitoring import MetricsCollector
from flowsentinel.parser.packet import Packet


@dataclass(slots=True)
class PipelineResult:
    """Summary of records and alerts produced from an offline or batch pipeline run."""

    packets_processed: int = 0
    flows_emitted: int = 0
    alerts_emitted: int = 0
    alerts_suppressed: int = 0
    features: list[FlowFeatures] = field(default_factory=list)
    alerts: list[Alert] = field(default_factory=list)


class DetectionPipeline:
    """Stateful FlowSentinel NIDS processing pipeline (SRS Section 4.4).

    Orchestrates:
      1. Bidirectional flow assembly (`FlowTable`) & sliding host windows (`HostWindowManager`).
      2. Continuous rule detectors (port scan, host sweep, SYN flood, brute force).
      3. Emitted flow ML/Hybrid scoring (`HybridDetector`) + explainability (`ExplainerEngine`).
      4. Cooldown deduplication (`AlertDeduplicator`), SQLite WAL storage (`AlertStore`),
         telemetry counters (`MetricsCollector`), and PSI drift checks (`PSIDriftDetector`).
    """

    def __init__(
        self,
        config: dict[str, Any] | None = None,
        alert_store: AlertStore | None = None,
        model_artifact: SafeModelArtifact | None = None,
        metrics: MetricsCollector | None = None,
        drift_detector: PSIDriftDetector | None = None,
    ) -> None:
        cfg = config or {}
        flow_cfg = cfg.get("flows", {})
        feat_cfg = cfg.get("features", {})
        det_cfg = cfg.get("detectors", {})
        ml_cfg = cfg.get("ml", {})

        self.metrics = metrics if metrics is not None else MetricsCollector()
        self.alert_store = alert_store
        self.drift_detector = drift_detector

        self.flow_table = FlowTable(
            idle_timeout_s=float(flow_cfg.get("idle_timeout_s", 60.0)),
            active_timeout_s=float(flow_cfg.get("active_timeout_s", 120.0)),
            max_active_flows=int(flow_cfg.get("max_active_flows", 100_000)),
        )
        self.window_manager = HostWindowManager(
            window_s=float(feat_cfg.get("host_window_s", 10.0)),
        )

        # Build rule detectors from configuration
        ps_cfg = det_cfg.get("port_scan", {})
        sf_cfg = det_cfg.get("syn_flood", {})
        bf_cfg = det_cfg.get("brute_force", {})
        hs_cfg = det_cfg.get("host_sweep", {})

        self.port_scan = PortScanDetector(
            min_unique_ports=int(ps_cfg.get("min_unique_ports", 50)),
            window_s=float(ps_cfg.get("window_s", 10.0)),
            min_entropy_bits=float(ps_cfg.get("min_entropy_bits", 4.0)),
            enabled=bool(ps_cfg.get("enabled", True)),
        )
        self.host_sweep = HostSweepDetector(
            min_unique_hosts=int(hs_cfg.get("min_unique_hosts", 20)),
            window_s=float(hs_cfg.get("window_s", 10.0)),
            enabled=bool(hs_cfg.get("enabled", True)),
        )
        self.syn_flood = SynFloodDetector(
            syn_rate_per_s=float(sf_cfg.get("syn_rate_per_s", 200.0)),
            max_completion_ratio=float(sf_cfg.get("max_completion_ratio", 0.10)),
            enabled=bool(sf_cfg.get("enabled", True)),
        )
        self.brute_force = BruteForceDetector(
            min_connections=int(bf_cfg.get("min_connections", 20)),
            window_s=float(bf_cfg.get("window_s", 60.0)),
            monitored_ports=tuple(bf_cfg.get("ports", (21, 22, 23, 3389))),
            enabled=bool(bf_cfg.get("enabled", True)),
        )

        ml_enabled = bool(ml_cfg.get("enabled", False)) and model_artifact is not None
        self.hybrid_detector = HybridDetector(
            rule_detectors=[self.port_scan, self.host_sweep],
            model_artifact=model_artifact,
            ml_enabled=ml_enabled,
            threshold=float(ml_cfg.get("threshold", 0.80)),
            explain_top_k=int(ml_cfg.get("explain_top_k", 5)),
        )
        self.explainer = ExplainerEngine(top_k=int(ml_cfg.get("explain_top_k", 5)))
        self.deduplicator = AlertDeduplicator(cooldown_s=float(det_cfg.get("cooldown_s", 60.0)))

        # Keep bounded cache of recent emitted flows for /flows/{id} lookup
        self.recent_flows: dict[str, FlowFeatures] = {}
        self._max_recent_flows = 10_000

    def _emit_alert(self, candidate: Alert, event_ts: float, result: PipelineResult | None) -> None:
        self.explainer.ensure_alert_explained(candidate)
        accepted = self.deduplicator.process_alert(candidate, current_ts=event_ts)
        if accepted is None:
            if result is not None:
                result.alerts_suppressed += 1
            return

        if self.alert_store is not None:
            self.alert_store.add_alert(accepted)
        self.metrics.record_alert(accepted.type, 1)
        if result is not None:
            result.alerts.append(accepted)
            result.alerts_emitted += 1

    def _handle_emitted_flow(
        self,
        flow: FlowRecord,
        win_features: HostWindowFeatures | None,
        result: PipelineResult | None,
    ) -> FlowFeatures:
        feats = extract_flow_features(flow)
        if len(self.recent_flows) >= self._max_recent_flows:
            # Drop oldest inserted flow entry cleanly
            oldest_key = next(iter(self.recent_flows))
            del self.recent_flows[oldest_key]
        self.recent_flows[feats.flow_id] = feats

        if result is not None:
            result.features.append(feats)
            result.flows_emitted += 1

        if self.drift_detector is not None:
            feat_dict = feats.to_dict()
            numeric = {k: float(v) for k, v in feat_dict.items() if k.startswith("f_")}
            self.drift_detector.observe(numeric, timestamp=flow.end_ts)

        for alert in self.hybrid_detector.evaluate_flow(
            flow, window_features=win_features, target_ip=feats.dst_ip
        ):
            self._emit_alert(alert, flow.end_ts, result)

        return feats

    def process_packet(
        self,
        packet: Packet,
        result: PipelineResult | None = None,
    ) -> list[FlowFeatures]:
        """Process a single immutable Packet through all pipeline stages."""
        self.metrics.inc_packets_read(1)
        if result is not None:
            result.packets_processed += 1

        win_features = self.window_manager.update_from_packet(packet)

        # Continuous packet-level & host-window rule evaluation
        window_alerts: list[Alert] = []
        for det in (self.port_scan, self.host_sweep):
            if det.enabled:
                window_alerts.extend(det.evaluate(win_features, target_ip=packet.dst_ip))
        if self.syn_flood.enabled:
            window_alerts.extend(self.syn_flood.evaluate_packet(packet))
        if self.brute_force.enabled:
            window_alerts.extend(self.brute_force.evaluate_packet(packet))

        for alert in window_alerts:
            self._emit_alert(alert, packet.timestamp, result)

        # Update flow table and evaluate emitted expired/closed flows
        prev_evictions = getattr(self.flow_table, "evicted_count", 0)
        emitted_flows = self.flow_table.process_packet(packet)
        new_evictions = getattr(self.flow_table, "evicted_count", 0)
        if new_evictions > prev_evictions:
            self.metrics.inc_evictions(new_evictions - prev_evictions)
        self.metrics.set_active_flows(self.flow_table.active_count)

        emitted_features: list[FlowFeatures] = []
        for flow in emitted_flows:
            src_win = self.window_manager.get_features(flow.initiator[0])
            emitted_features.append(self._handle_emitted_flow(flow, src_win, result))

        return emitted_features

    def flush(self, result: PipelineResult | None = None) -> list[FlowFeatures]:
        """Flush all remaining open flows at end of stream or shutdown (FR-FLW-05, NFR-REL-02)."""
        flushed_features: list[FlowFeatures] = []
        for flow in self.flow_table.flush():
            src_win = self.window_manager.get_features(flow.initiator[0])
            flushed_features.append(self._handle_emitted_flow(flow, src_win, result))
        self.metrics.set_active_flows(0)
        return flushed_features

    def run_packets(self, packets: Iterable[Packet]) -> PipelineResult:
        """Process a complete packet stream and flush remaining flows."""
        result = PipelineResult()
        for pkt in packets:
            self.process_packet(pkt, result=result)
        self.flush(result=result)
        return result
