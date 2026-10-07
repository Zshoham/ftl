"""Every result metric, declared once.

A :class:`Metric` names a numeric result field; the comment above each entry
states its meaning and unit. Derived metrics compute a per-trial value from
recorded fields. The statistics engine summarizes every metric marked
``summarize``. Protocols add their own telemetry metrics on their registry entry
under the ``proto.`` namespace, so new telemetry needs no reporting change.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
from numbers import Real
from typing import Any, Callable, Mapping

TELEMETRY_PREFIX = "proto."


@dataclass(frozen=True, slots=True)
class Metric:
    """A numeric row field: its key, a short label, whether statistics summarize it, and an
    optional derivation from other recorded fields of the same row."""

    key: str
    label: str
    summarize: bool = True
    derive: Callable[[Mapping[str, Any]], float | None] | None = None


def _field(row: Mapping[str, Any], key: str) -> float | None:
    value = row.get(key)
    if isinstance(value, bool) or not isinstance(value, Real):
        return None
    try:
        value = float(value)
    except OverflowError:
        return None
    return value if math.isfinite(value) else None


def _total_wire(row):
    forward, reverse = _field(row, "forward_wire_bytes"), _field(row, "reverse_wire_bytes")
    return None if forward is None or reverse is None else forward + reverse


def _forward_overhead(row):
    forward, delivered = _field(row, "forward_wire_bytes"), _field(row, "delivered_bytes")
    return None if forward is None or delivered is None else forward - delivered


def _overhead(row):
    forward, reverse = _forward_overhead(row), _field(row, "reverse_wire_bytes")
    return None if forward is None or reverse is None else forward + reverse


def _overhead_ratio(row):
    overhead, delivered = _overhead(row), _field(row, "delivered_bytes")
    return None if overhead is None or delivered is None or delivered <= 0 else overhead / delivered


def _reverse_share(row):
    overhead, reverse = _overhead(row), _field(row, "reverse_wire_bytes")
    return None if overhead is None or reverse is None or overhead <= 0 else reverse / overhead


def _reverse_rate(row):
    reverse, elapsed = _field(row, "reverse_wire_bytes"), _field(row, "elapsed_s")
    return None if reverse is None or elapsed is None or elapsed <= 0 else reverse / elapsed


def _loss_ratio(direction):
    def derive(row):
        lost, frames = _field(row, f"{direction}_lost_frames"), _field(row, f"{direction}_frames")
        return None if lost is None or frames is None or frames <= 0 else lost / frames
    return derive


METRICS: tuple[Metric, ...] = (
    # Delivered file bytes over the adapter's elapsed seconds; not packet or wire traffic. [B/s]
    Metric("goodput_Bps", "Delivered rate"),
    # Wall time of the upload adapter: connection, authentication and transfer. [s]
    Metric("elapsed_s", "Elapsed time per trial"),
    # File bytes verified at the receiver. [B]
    Metric("delivered_bytes", "Delivered bytes per trial"),
    # Bytes the sender transmitted, before emulated loss (retransmissions included), as counted by the
    # sender's capture; a missing counter is a gap. [B]
    Metric("forward_wire_bytes", "Forward wire bytes per trial"),
    # Bytes the receiver transmitted, before emulated loss, as counted by the receiver's capture. [B]
    Metric("reverse_wire_bytes", "Reverse wire bytes per trial"),
    # Share of the sender's frames the link dropped: sent at one end, never received at the other. [ratio]
    Metric("forward_loss_ratio", "Forward frame loss", derive=_loss_ratio("forward")),
    # Share of the receiver's frames the link dropped. [ratio]
    Metric("reverse_loss_ratio", "Reverse frame loss", derive=_loss_ratio("reverse")),
    # Mean per-file time from the adapter start until the whole file was visible at the receiver. [s]
    Metric("completion_mean_s", "Mean time to delivery"),
    # 95th percentile of the per-file times to delivery inside one trial. [s]
    Metric("completion_p95_s", "Completion p95 time"),
    # First sender/receiver frame until 5% of forward bytes had arrived at the receiver. [s]
    Metric("setup_s", "Setup phase"),
    # Time in which the middle 90% of forward bytes arrived at the receiver. [s]
    Metric("bulk_s", "Bulk phase"),
    # 95% of forward bytes until the last sender/receiver frame: final acknowledgements, commit, teardown
    # and stalls. [s]
    Metric("tail_s", "Tail phase"),
    # Longest silence between consecutive sender/receiver frames. [s]
    Metric("max_idle_gap_s", "Largest idle gap"),
    # Median per-file time to delivery. [s]
    Metric("completion_p50_s", "Completion p50 time", summarize=False),
    # 99th percentile per-file time to delivery. [s]
    Metric("completion_p99_s", "Completion p99 time", summarize=False),
    # Forward plus reverse wire bytes of one trial. [B]
    Metric("total_wire_bytes", "Total wire bytes", derive=_total_wire),
    # Forward wire bytes minus delivered bytes: framing, headers, control and retransmissions. [B]
    Metric("forward_overhead_bytes", "Forward overhead", derive=_forward_overhead),
    # Forward overhead plus reverse bytes over delivered bytes. [ratio]
    Metric("overhead_ratio", "Overhead ratio", derive=_overhead_ratio),
    # Reverse bytes over total overhead. [ratio]
    Metric("reverse_overhead_share", "Reverse share of overhead", derive=_reverse_share),
    # Reverse bytes over elapsed seconds. [B/s]
    Metric("reverse_rate_Bps", "Reverse wire rate", derive=_reverse_rate),
    # Frames the sender transmitted, before emulated loss. [frames]
    Metric("forward_frames", "Forward frames per trial"),
    # Frames the receiver transmitted, before emulated loss. [frames]
    Metric("reverse_frames", "Reverse frames per trial"),
    # Sender frames the receiver's capture never recorded. [frames]
    Metric("forward_lost_frames", "Forward lost frames"),
    # Receiver frames the sender's capture never recorded. [frames]
    Metric("reverse_lost_frames", "Reverse lost frames"),
    # Bytes of the sender's frames the link dropped. [B]
    Metric("forward_lost_bytes", "Forward lost bytes"),
    # Bytes of the receiver's frames the link dropped. [B]
    Metric("reverse_lost_bytes", "Reverse lost bytes"),
    # Transfer payload that reached the receiver after the same bytes had already arrived: retransmissions
    # the receiver did not need. [B]
    Metric("forward_duplicate_bytes", "Duplicate payload received"),
    # netem's own forward drop counter; a cross-check of forward lost frames. [frames]
    Metric("forward_netem_drops", "Forward netem drops", summarize=False),
    # netem's own reverse drop counter; a cross-check of reverse lost frames. [frames]
    Metric("reverse_netem_drops", "Reverse netem drops", summarize=False),
    # Captured frames that were not sender/receiver traffic; the lab link should carry none. [frames]
    Metric("other_frames", "Foreign frames", summarize=False),
)

_BY_KEY = {metric.key: metric for metric in METRICS}


def telemetry(key: str, label: str) -> Metric:
    """A protocol-reported counter; its row field is ``proto.<key>``, summarized like any shared metric."""
    return Metric(TELEMETRY_PREFIX + key, label)


def metric(key: str) -> Metric | None:
    return _BY_KEY.get(key)


def telemetry_values(declared: tuple[Metric, ...], reported: Any) -> dict[str, float]:
    """The declared telemetry an adapter reported, as ``proto.*`` row fields; others are ignored."""
    if not isinstance(reported, Mapping):
        return {}
    values = {}
    for item in declared:
        value = _field(reported, item.key[len(TELEMETRY_PREFIX):])
        if value is not None:
            values[item.key] = value
    return values


__all__ = ["METRICS", "Metric", "TELEMETRY_PREFIX", "metric", "telemetry", "telemetry_values"]
