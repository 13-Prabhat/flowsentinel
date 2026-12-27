from __future__ import annotations

import logging
import queue
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final

from flowsentinel.monitoring import MetricsCollector
from flowsentinel.parser.frames import ParseError, parse_frame
from flowsentinel.parser.packet import Packet

logger = logging.getLogger(__name__)

DEFAULT_QUEUE_SIZE: Final[int] = 10_000


@dataclass(frozen=True, slots=True)
class CaptureInterface:
    """Metadata describing an available host network capture interface (FR-CAP-06)."""

    name: str
    description: str = ""
    addresses: tuple[str, ...] = ()


def list_interfaces() -> list[CaptureInterface]:
    """List network interfaces available for live packet capture (FR-CAP-06).

    Confines optional GPL-2.0 `scapy` import exclusively to this capture module (NFR-ETH-05).
    """
    try:
        from scapy.all import get_if_list
    except ImportError as exc:
        raise ImportError(
            "Scapy (with Npcap/libpcap) is required for live capture interface discovery. "
            "Install the 'capture' extra: pip install flowsentinel[capture]."
        ) from exc

    interfaces: list[CaptureInterface] = []
    for iface_name in get_if_list():
        interfaces.append(CaptureInterface(name=str(iface_name)))
    return interfaces


class LiveCaptureEngine:
    """Producer-consumer live capture pipeline using a bounded queue (FR-CAP-05, FR-CAP-07).

    Architecture (SRS Section 4.5):
      - Capture thread enqueues `(timestamp, raw_bytes)` tuples into a bounded `queue.Queue`.
      - When the queue is full, incoming frames are dropped non-blockingly and counted via
        `MetricsCollector.inc_packets_dropped()` so memory remains strictly bounded (NFR-SCL-01).
      - Processing thread parses frames via `parse_frame()` (pure Python, zero Scapy dependency),
        skipping non-IPv4 silently and counting malformed frames.
    """

    def __init__(
        self,
        interface: str | None = None,
        bpf_filter: str = "ip",
        queue_maxsize: int = DEFAULT_QUEUE_SIZE,
        metrics: MetricsCollector | None = None,
        on_packet: Callable[[Packet], None] | None = None,
    ) -> None:
        if queue_maxsize < 1:
            raise ValueError(f"queue_maxsize must be >= 1; got {queue_maxsize}")

        self.interface = interface
        self.bpf_filter = bpf_filter
        self.queue_maxsize = int(queue_maxsize)
        self.metrics = metrics if metrics is not None else MetricsCollector()
        self.on_packet = on_packet

        self._queue: queue.Queue[tuple[float, bytes] | None] = queue.Queue(
            maxsize=self.queue_maxsize
        )
        self._stop_event = threading.Event()
        self._capture_thread: threading.Thread | None = None
        self._process_thread: threading.Thread | None = None
        self._running = False

    @property
    def queue_size(self) -> int:
        """Current number of raw frames waiting in the bounded queue."""
        return self._queue.qsize()

    def enqueue_frame(self, timestamp: float, raw_frame: bytes) -> bool:
        """Attempt non-blocking enqueue of a captured raw Ethernet frame (FR-CAP-07).

        Returns:
            True if queued successfully; False if dropped due to bounded queue saturation.
        """
        self.metrics.inc_packets_read(1)
        try:
            self._queue.put_nowait((float(timestamp), raw_frame))
            return True
        except queue.Full:
            self.metrics.inc_packets_dropped(1)
            return False

    def _scapy_capture_loop(self) -> None:
        """Capture loop using Scapy AsyncSniffer / sniff (NFR-ETH-05)."""
        try:
            from scapy.all import sniff
        except ImportError as exc:
            logger.error("Live capture failed: Scapy is not installed (%s).", exc)
            self._stop_event.set()
            return

        def _handle_scapy_pkt(pkt: Any) -> None:
            if self._stop_event.is_set():
                return
            ts = float(getattr(pkt, "time", time.time()))
            raw_bytes = bytes(pkt)
            self.enqueue_frame(ts, raw_bytes)

        logger.info(
            "Starting live capture on interface=%s bpf_filter='%s'",
            self.interface,
            self.bpf_filter,
        )
        try:
            sniff(
                iface=self.interface,
                filter=self.bpf_filter or None,
                prn=_handle_scapy_pkt,
                store=False,
                stop_filter=lambda _: self._stop_event.is_set(),
            )
        except Exception as exc:
            logger.error("Capture error on interface '%s': %s", self.interface, exc)
            self._stop_event.set()

    def _handle_raw_item(self, item: tuple[float, bytes]) -> bool:
        """Parse one queued (timestamp, raw_frame) pair and forward valid Packet."""
        ts, raw_frame = item
        try:
            parsed = parse_frame(raw_frame, timestamp=ts)
        except ParseError:
            self.metrics.inc_parse_errors(1)
            return False

        if parsed is not None and self.on_packet is not None:
            self.on_packet(parsed)
        return True

    def _processing_loop(self) -> None:
        """Consumer loop reading bounded queue, parsing frames, and invoking callback."""
        while True:
            if self._stop_event.is_set() and self._queue.empty():
                break

            try:
                item = self._queue.get(timeout=0.1)
            except queue.Empty:
                continue

            try:
                if item is None:
                    break
                self._handle_raw_item(item)
            finally:
                self._queue.task_done()

    def start(self, capture_fn: Callable[[], None] | None = None) -> None:
        """Start capture and processing threads (FR-CAP-05, FR-CAP-07).

        Args:
            capture_fn: Optional custom capture producer loop (useful for tests/replay).
                        Defaults to Scapy live capture on `self.interface`.
        """
        if self._running:
            return
        self._stop_event.clear()
        self._running = True

        target_capture = capture_fn if capture_fn is not None else self._scapy_capture_loop
        self._process_thread = threading.Thread(
            target=self._processing_loop,
            name="flowsentinel-process",
            daemon=True,
        )
        self._capture_thread = threading.Thread(
            target=target_capture,
            name="flowsentinel-capture",
            daemon=True,
        )
        self._process_thread.start()
        self._capture_thread.start()

    def process_pending(self, timeout_s: float = 2.0) -> int:
        """Drain queued frames synchronously (convenient for offline testing)."""
        processed = 0
        deadline = time.monotonic() + timeout_s
        while not self._queue.empty() and time.monotonic() < deadline:
            try:
                item = self._queue.get_nowait()
            except queue.Empty:
                break
            try:
                if item is not None and self._handle_raw_item(item):
                    processed += 1
            finally:
                self._queue.task_done()
        return processed

    def stop(self, timeout_s: float = 5.0) -> None:
        """Signal clean shutdown, flush pending queued packets, and join threads (NFR-REL-02)."""
        self._stop_event.set()
        if self._capture_thread is not None and self._capture_thread.is_alive():
            self._capture_thread.join(timeout=timeout_s / 2.0)

        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass

        if self._process_thread is not None and self._process_thread.is_alive():
            self._process_thread.join(timeout=timeout_s / 2.0)

        self._running = False
