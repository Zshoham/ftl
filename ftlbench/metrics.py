"""Every result metric, declared once.

A :class:`Metric` names a numeric result field with its label, unit and plain
meaning, and where its value comes from (``source``). Derived metrics compute a
per-trial value from recorded fields. The statistics engine summarizes every
metric marked ``summarize`` and records its unit; the report takes labels,
units and meanings from here; the Trial lifecycle takes its capture and phase
field lists from here (:func:`fields`). Protocols add their own telemetry
metrics on their registry entry under the ``proto.`` namespace, so new
telemetry needs no reporting change.
"""
from __future__ import annotations

from dataclasses import KW_ONLY, dataclass
import math
from numbers import Real
from typing import Any, Callable, Mapping

TELEMETRY_PREFIX = "proto."


# Where a metric's per-trial value comes from; ``netem`` is the link emulator's own counters (tc -s qdisc),
# an independent check on the captures.
SOURCES = ("trial", "capture", "netem", "phase", "delivery", "derived", "telemetry")


@dataclass(frozen=True, slots=True)
class Metric:
    """A numeric row field: its key, a short label, whether statistics summarize it, an optional
    derivation from other recorded fields of the same row and, by keyword, its unit (``B/s``, ``s``,
    ``B``, ``ratio``, ``frames``), plain meaning, ``source`` (one of :data:`SOURCES`) and, for headline
    metrics, which direction is ``better``."""

    key: str
    label: str
    summarize: bool = True
    derive: Callable[[Mapping[str, Any]], float | None] | None = None
    _: KW_ONLY
    unit: str = ""
    meaning: str = ""
    source: str = "telemetry"
    better: str | None = None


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
    Metric("goodput_Bps", "Delivered rate", unit="B/s",
           meaning="Delivered file bytes divided by the trial's elapsed time; not packet or wire traffic.",
           source="trial", better="higher"),
    Metric("elapsed_s", "Elapsed time per trial", unit="s",
           meaning="Wall time of the client transfer command: connect, authenticate, transfer.",
           source="trial", better="lower"),
    Metric("delivered_bytes", "Delivered bytes per trial", unit="B",
           meaning="File bytes verified at the receiver.",
           source="trial"),
    Metric("forward_wire_bytes", "Forward wire bytes per trial", unit="B",
           meaning="Bytes the sender transmitted, before emulated loss (retransmissions included), as counted by the "
           "sender's capture; a missing counter is a gap.", source="capture"),
    Metric("reverse_wire_bytes", "Reverse wire bytes per trial", unit="B",
           meaning="Bytes the receiver transmitted, before emulated loss, as counted by the receiver's capture.",
           source="capture"),
    Metric("forward_loss_ratio", "Forward frame loss", unit="ratio",
           meaning="Share of the sender's frames the receiver's capture never recorded: a capture estimate of "
           "link loss, not confirmed drops (see forward netem drops).",
           derive=_loss_ratio("forward"), source="derived"),
    Metric("reverse_loss_ratio", "Reverse frame loss", unit="ratio",
           meaning="Share of the receiver's frames the sender's capture never recorded: a capture estimate of "
           "link loss, not confirmed drops.",
           derive=_loss_ratio("reverse"), source="derived"),
    Metric("completion_mean_s", "Mean time to delivery", unit="s",
           meaning="Mean per-file time from availability until the whole file was visible at the receiver.",
           source="delivery"),
    Metric("completion_p95_s", "Completion p95 time", unit="s",
           meaning="95th percentile of the per-file times to delivery inside one trial.", source="delivery"),
    Metric("setup_s", "Setup phase", unit="s",
           meaning="First sender/receiver frame until 5% of forward bytes had arrived at the receiver.",
           source="phase"),
    Metric("bulk_s", "Bulk phase", unit="s",
           meaning="Time in which the middle 90% of forward bytes arrived at the receiver.",
           source="phase"),
    Metric("tail_s", "Tail phase", unit="s",
           meaning="95% of forward bytes until the last sender/receiver frame: final acknowledgements, commit, "
           "teardown and stalls.", source="phase"),
    Metric("max_idle_gap_s", "Largest idle gap", unit="s",
           meaning="Longest run of consecutive 1 ms bins with no sender/receiver frame arriving, between the first "
           "and last active bins; frames lost in transit do not count as arrivals.",
           source="phase"),
    Metric("completion_p50_s", "Completion p50 time", unit="s",
           meaning="Median per-file time to delivery.",
           summarize=False, source="delivery"),
    Metric("completion_p99_s", "Completion p99 time", unit="s",
           meaning="99th percentile per-file time to delivery.",
           summarize=False, source="delivery"),
    Metric("total_wire_bytes", "Total wire bytes", unit="B",
           meaning="Every byte either side put on the link, including headers, acknowledgements and retransmissions.",
           derive=_total_wire, source="derived"),
    Metric("forward_overhead_bytes", "Forward overhead", unit="B",
           meaning="Forward wire bytes minus delivered bytes: framing, headers, control and retransmissions.",
           derive=_forward_overhead, source="derived"),
    Metric("overhead_ratio", "Overhead ratio", unit="ratio",
           meaning="Bytes on the link beyond the delivered files (headers, acknowledgements, control messages and "
           "anything sent twice) over the delivered bytes.", derive=_overhead_ratio, source="derived",
           better="lower"),
    Metric("reverse_overhead_share", "Reverse share of overhead", unit="ratio",
           meaning="Reverse bytes over total overhead.",
           derive=_reverse_share, source="derived"),
    Metric("reverse_rate_Bps", "Reverse wire rate", unit="B/s",
           meaning="Reverse bytes over elapsed seconds.",
           derive=_reverse_rate, source="derived"),
    Metric("forward_frames", "Forward frames per trial", unit="frames",
           meaning="Frames the sender transmitted, before emulated loss.", source="capture"),
    Metric("reverse_frames", "Reverse frames per trial", unit="frames",
           meaning="Frames the receiver transmitted, before emulated loss.", source="capture"),
    Metric("forward_lost_frames", "Forward lost frames", unit="frames",
           meaning="Sender frames the receiver's capture never recorded.", source="capture"),
    Metric("reverse_lost_frames", "Reverse lost frames", unit="frames",
           meaning="Receiver frames the sender's capture never recorded.", source="capture"),
    Metric("forward_lost_bytes", "Forward lost bytes", unit="B",
           meaning="Bytes of the sender's frames the receiver's capture never recorded; a capture estimate, not "
           "confirmed drops.", source="capture"),
    Metric("reverse_lost_bytes", "Reverse lost bytes", unit="B",
           meaning="Bytes of the receiver's frames the sender's capture never recorded; a capture estimate, not "
           "confirmed drops.", source="capture"),
    Metric("forward_duplicate_bytes", "Duplicate payload received", unit="B",
           meaning="Transfer payload that reached the receiver after the same bytes had already arrived: "
           "retransmissions the receiver did not need.", source="capture"),
    Metric("forward_netem_drops", "Forward netem drops", unit="frames",
           meaning="netem's own forward drop counter; a cross-check of forward lost frames.", summarize=False,
           source="netem"),
    Metric("reverse_netem_drops", "Reverse netem drops", unit="frames",
           meaning="netem's own reverse drop counter; a cross-check of reverse lost frames.", summarize=False,
           source="netem"),
    Metric("other_frames", "Foreign frames", unit="frames",
           meaning="Captured frames that were not sender/receiver traffic; the lab link should carry none.",
           summarize=False, source="capture"),
)

_BY_KEY = {metric.key: metric for metric in METRICS}


def telemetry(key: str, label: str) -> Metric:
    """A protocol-reported counter; its row field is ``proto.<key>``, summarized like any shared metric."""
    return Metric(TELEMETRY_PREFIX + key, label)


def metric(key: str) -> Metric | None:
    return _BY_KEY.get(key)


def fields(*sources: str) -> tuple[str, ...]:
    """Keys of every catalog metric from any of ``sources``, in catalog order."""
    unknown = sorted(set(sources) - set(SOURCES))
    if unknown:
        raise ValueError(f"unknown metric source(s): {', '.join(unknown)}")
    return tuple(item.key for item in METRICS if item.source in sources)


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


__all__ = ["METRICS", "Metric", "SOURCES", "TELEMETRY_PREFIX", "fields", "metric", "telemetry", "telemetry_values"]
