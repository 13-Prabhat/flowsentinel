"""Explainability and human-readable reason templates for FlowSentinel.

Reference: FlowSentinel SRS v1.0 Section 5.7 (FR-EXP-01, FR-EXP-02, FR-EXP-04),
Section 8.6 (NFR-USE-03), and Appendix C (Sample Alert Reasons).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final


@dataclass(frozen=True, slots=True)
class FeatureExplanation:
    """Plain-language explanation templates for a specific network flow feature."""

    feature_name: str
    plain_name: str
    positive_phrase: str
    negative_phrase: str
    low_value_phrase: str | None = None
    high_value_phrase: str | None = None


# Plain-language templates mapping features to human-readable text without ML jargon (FR-EXP-04)
# Aligned with Appendix C sample payloads.
FEATURE_EXPLANATIONS: Final[dict[str, FeatureExplanation]] = {
    "f_pps": FeatureExplanation(
        feature_name="f_pps",
        plain_name="packets per second",
        positive_phrase="many short connections: packets per second is very high",
        negative_phrase="unusually low packet transmission rate",
        high_value_phrase="many short connections: packets per second is very high",
        low_value_phrase="packet transmission rate is unusually sparse",
    ),
    "f_bps": FeatureExplanation(
        feature_name="f_bps",
        plain_name="bytes per second",
        positive_phrase="data transfer rate is significantly elevated",
        negative_phrase="data transfer rate is lower than baseline",
        high_value_phrase="traffic throughput is exceptionally high",
        low_value_phrase="throughput is minimal",
    ),
    "f_bytes_fwd": FeatureExplanation(
        feature_name="f_bytes_fwd",
        plain_name="forward bytes",
        positive_phrase="outbound data transfer volume is significantly elevated",
        negative_phrase="outbound byte volume within expected baseline",
        high_value_phrase="massive outbound data volume",
        low_value_phrase="minimal outbound bytes",
    ),
    "f_bytes_bwd": FeatureExplanation(
        feature_name="f_bytes_bwd",
        plain_name="backward bytes",
        positive_phrase="inbound response data volume is unusually high",
        negative_phrase="inbound byte volume aligns with normal server response",
        high_value_phrase="massive inbound data volume",
        low_value_phrase="sparse response bytes",
    ),
    "f_pkts_fwd": FeatureExplanation(
        feature_name="f_pkts_fwd",
        plain_name="forward packet count",
        positive_phrase="abnormally high packet volume sent by initiator",
        negative_phrase="forward packet count is normal",
    ),
    "f_pkts_bwd": FeatureExplanation(
        feature_name="f_pkts_bwd",
        plain_name="backward packet count",
        positive_phrase="elevated response packet count from destination",
        negative_phrase="response packet volume is standard",
    ),
    "f_duration_s": FeatureExplanation(
        feature_name="f_duration_s",
        plain_name="flow duration",
        positive_phrase="flow duration is unusually short or long",
        negative_phrase="flow duration aligns with typical conversational traffic",
        high_value_phrase="unusually prolonged connection duration",
        low_value_phrase="brief ephemeral connection lifespan",
    ),
    "f_syn": FeatureExplanation(
        feature_name="f_syn",
        plain_name="SYN packet count",
        positive_phrase="SYN count is much larger than normal",
        negative_phrase="normal or low SYN flag count",
        high_value_phrase="SYN count is much larger than normal",
        low_value_phrase="low SYN flag count",
    ),
    "f_fin": FeatureExplanation(
        feature_name="f_fin",
        plain_name="FIN packet count",
        positive_phrase="abnormal connection termination pattern (elevated FIN flags)",
        negative_phrase="normal FIN flag frequency",
    ),
    "f_rst": FeatureExplanation(
        feature_name="f_rst",
        plain_name="RST packet count",
        positive_phrase="abrupt connection resets observed (elevated RST flags)",
        negative_phrase="minimal connection resets",
    ),
    "f_psh": FeatureExplanation(
        feature_name="f_psh",
        plain_name="PSH packet count",
        positive_phrase="rapid push flag activity observed",
        negative_phrase="standard push flag frequency",
    ),
    "f_ack": FeatureExplanation(
        feature_name="f_ack",
        plain_name="ACK packet count",
        positive_phrase="unusual ACK flag ratio relative to flow size",
        negative_phrase="standard acknowledgment pattern",
    ),
    "f_len_mean": FeatureExplanation(
        feature_name="f_len_mean",
        plain_name="average packet size",
        positive_phrase="very small average packet size",
        negative_phrase="average packet size is consistent with standard traffic",
        low_value_phrase="very small average packet size",
        high_value_phrase="abnormally large average packet size",
    ),
    "f_len_max": FeatureExplanation(
        feature_name="f_len_max",
        plain_name="maximum packet size",
        positive_phrase="maximum packet size deviates strongly from protocol norms",
        negative_phrase="maximum packet size within expected range",
    ),
    "f_payload_pkts": FeatureExplanation(
        feature_name="f_payload_pkts",
        plain_name="payload-carrying packets",
        positive_phrase="few payload-carrying packets",
        negative_phrase="healthy volume of payload-carrying packets",
        low_value_phrase="few payload-carrying packets",
        high_value_phrase="substantial volume of data-carrying packets",
    ),
    "f_iat_mean": FeatureExplanation(
        feature_name="f_iat_mean",
        plain_name="average packet inter-arrival time",
        positive_phrase="rapid packet transmission with minimal inter-arrival delay",
        negative_phrase="inter-packet arrival timing is regular",
    ),
    "f_iat_max": FeatureExplanation(
        feature_name="f_iat_max",
        plain_name="maximum packet inter-arrival time",
        positive_phrase="long gap before the last packet is not typical here",
        negative_phrase="long gap before the last packet is not typical here",
        high_value_phrase="long gap before the last packet is not typical here",
    ),
    "f_win_fwd": FeatureExplanation(
        feature_name="f_win_fwd",
        plain_name="forward initial window size",
        positive_phrase="initiator TCP window size is atypical for legitimate OS stacks",
        negative_phrase="initiator TCP window size matches common operating systems",
    ),
    "h_unique_dst_ports": FeatureExplanation(
        feature_name="h_unique_dst_ports",
        plain_name="unique destination ports",
        positive_phrase="contacting an unusually wide range of distinct ports",
        negative_phrase="focused on few destination ports",
    ),
    "h_unique_dst_hosts": FeatureExplanation(
        feature_name="h_unique_dst_hosts",
        plain_name="unique destination hosts",
        positive_phrase="connecting across multiple distinct hosts in short timeframe",
        negative_phrase="traffic confined to single destination host",
    ),
    "h_port_entropy_bits": FeatureExplanation(
        feature_name="h_port_entropy_bits",
        plain_name="destination port entropy",
        positive_phrase="destination ports are widely dispersed across port space",
        negative_phrase="destination ports follow concentrated distribution",
    ),
    "h_syn_only_ratio": FeatureExplanation(
        feature_name="h_syn_only_ratio",
        plain_name="SYN-only ratio",
        positive_phrase="high proportion of SYN attempts without completed handshakes",
        negative_phrase="handshakes completing normally",
    ),
    "h_new_conn_rate": FeatureExplanation(
        feature_name="h_new_conn_rate",
        plain_name="new connection rate",
        positive_phrase="rapid burst of new outgoing connection attempts",
        negative_phrase="connection initiation rate is calm",
    ),
    "h_failed_ratio": FeatureExplanation(
        feature_name="h_failed_ratio",
        plain_name="failed connection ratio",
        positive_phrase="unusually high ratio of failed or rejected connections",
        negative_phrase="connection success rate is healthy",
    ),
}


def format_rule_reason(
    metric_name: str,
    measured: float | int,
    threshold: float | int,
    comparison: str = ">=",
    window_s: float | None = None,
    unit: str = "",
) -> str:
    """Format a rule-based detection reason stating measured value and threshold (FR-EXP-02).

    Example outputs (matching SRS Appendix C):
    - "unique destination ports = 100 (threshold >= 50) in 10 s"
    - "destination port entropy = 6.64 bits (threshold >= 4.0)"
    - "SYN-only ratio = 0.97"
    """
    measured_str = f"{measured:.2f}" if isinstance(measured, float) else str(measured)
    thresh_str = f"{threshold:.1f}" if isinstance(threshold, float) else str(threshold)
    unit_str = f" {unit}".rstrip() if unit else ""

    base = f"{metric_name} = {measured_str}{unit_str} (threshold {comparison} {thresh_str})"
    if window_s is not None:
        base += f" in {int(window_s)} s"
    return base


def format_shap_reason(
    feature_name: str,
    shap_value: float,
    feature_value: float | None = None,
) -> str:
    """Format a single feature attribution reason without ML jargon (FR-EXP-03, FR-EXP-04).

    Produces plain-language descriptions accompanied by direction and magnitude sign,
    matching SRS Appendix C format (e.g. 'SYN count is much larger than normal (+0.22)').
    """
    explanation = FEATURE_EXPLANATIONS.get(feature_name)
    sign_str = f"(+{shap_value:.2f})" if shap_value >= 0.0 else f"({shap_value:.2f})"

    if explanation is None:
        plain = feature_name.replace("f_", "").replace("h_", "").replace("_", " ")
        if shap_value >= 0.0:
            return f"{plain} is unusually elevated {sign_str}"
        return f"{plain} is lower than expected {sign_str}"

    if shap_value >= 0.0:
        if feature_value is not None and feature_value < 100.0 and explanation.low_value_phrase:
            phrase = explanation.low_value_phrase
        elif feature_value is not None and explanation.high_value_phrase:
            phrase = explanation.high_value_phrase
        else:
            phrase = explanation.positive_phrase
    else:
        phrase = explanation.negative_phrase

    return f"{phrase} {sign_str}"


def generate_shap_reasons(
    contributions: Sequence[tuple[str, float] | tuple[str, float, float | None]],
    max_reasons: int = 5,
) -> list[str]:
    """Generate top-k plain-language reasons ordered by attribution magnitude (FR-EXP-03).

    Args:
        contributions: Sequence of (feature_name, shap_value) or
          (feature_name, shap_value, feature_value).
        max_reasons: Maximum number of contributing features to include (default 5).

    Returns:
        List of formatted explanation strings without ML jargon.
    """
    if not contributions:
        return ["Traffic behavior deviated from established benign network patterns."]

    sorted_items = sorted(contributions, key=lambda item: abs(item[1]), reverse=True)
    selected = sorted_items[: max(1, max_reasons)]

    reasons: list[str] = []
    for item in selected:
        feat_name = item[0]
        shap_val = item[1]
        feat_val = item[2] if len(item) > 2 else None
        reasons.append(format_shap_reason(feat_name, shap_val, feat_val))

    return reasons
