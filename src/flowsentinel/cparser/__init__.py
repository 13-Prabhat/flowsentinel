"""Transparent C++ parser integration with automatic pure-Python fallback.
Reference: FlowSentinel SRS v1.0 Section 5.2 (FR-PAR-11), Section 8.1 (NFR-PERF-02),
and Section 8.8 (NFR-PRT-03).
"""

from __future__ import annotations

import logging
from typing import Any

from flowsentinel.parser.frames import ParseError
from flowsentinel.parser.frames import parse_frame as _py_parse_frame
from flowsentinel.parser.packet import Packet, TcpFlags

logger = logging.getLogger(__name__)
_cpp_mod: Any = None
try:
    from flowsentinel.cparser import _cparser as _loaded_cpp  # type: ignore[attr-defined]

    _cpp_mod = _loaded_cpp
except ImportError:
    _cpp_mod = None


def is_cpp_available() -> bool:
    """Return True if the compiled C++ pybind11 extension is importable (FR-PAR-11)."""
    return _cpp_mod is not None


def parser_backend() -> str:
    """Return active parser backend identifier: 'cpp' or 'python'."""
    return "cpp" if _cpp_mod is not None else "python"


def parse_frame_fast(frame: bytes, timestamp: float = 0.0) -> Packet | None:
    """Parse raw Ethernet frame via compiled C++ extension, falling back to Python (NFR-PRT-03).
    Guarantees identical `Packet` output and `ParseError` semantics on both paths.
    """

    if _cpp_mod is None:
        return _py_parse_frame(frame, timestamp=timestamp)
    try:
        tup = _cpp_mod.parse_frame_raw(frame, timestamp)
    except Exception as exc:
        if type(exc).__name__ == "ParseError":
            raise ParseError(str(exc)) from exc
        logger.warning("C++ parser runtime error (%s); falling back to Python.", exc)
        return _py_parse_frame(frame, timestamp=timestamp)
    if tup is None:
        return None
    ts, src_ip, dst_ip, proto, ttl, ip_len, payload_len, sport, dport, flags, seq, ack, win = tup
    return Packet(
        timestamp=float(ts),
        src_ip=str(src_ip),
        dst_ip=str(dst_ip),
        protocol=int(proto),
        ttl=int(ttl),
        ip_length=int(ip_len),
        payload_len=int(payload_len),
        src_port=None if sport is None else int(sport),
        dst_port=None if dport is None else int(dport),
        tcp_flags=None if flags is None else TcpFlags(int(flags)),
        seq=None if seq is None else int(seq),
        ack=None if ack is None else int(ack),
        window=None if win is None else int(win),
    )


__all__ = [
    "ParseError",
    "is_cpp_available",
    "parse_frame_fast",
    "parser_backend",
]
