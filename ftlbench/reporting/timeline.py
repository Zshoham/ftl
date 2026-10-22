"""Per-trial wire timelines built from the lab's captures.

A timeline document (``trials/NNNN-*/timeline.json``) holds, per bin, the
forward bytes that reached the receiver, the reverse bytes that reached the
sender, the bytes of frames sent in that bin and then lost, and the goodput:
transfer payload that reached the receiver for the first time (``None`` when
not recorded; see :mod:`ftlbench.reporting.goodput`). Beside the bins it holds
the transfer phases and, for a verified trial, ``deliveries``: when the
adapter started and when each file was first sent and became whole at the
receiver (:func:`deliveries`). The managed lab builds it from the captures at
both ends of the link with :func:`from_captures`.

Phases are protocol-agnostic. The bulk phase is the span in which the middle
90% of forward bytes arrived (from the bin reaching 5% of the forward total to
the bin reaching 95%); setup runs from the first flow bin to the bulk start,
tail from the bulk end to the end of the last flow bin, and the largest idle
gap is the longest run of bins with no flow in either direction.
"""
from __future__ import annotations

import json
from typing import Any, Iterable, Mapping, Sequence

from pathlib import Path

from ftlbench.reporting.capture import flow_frames

MAX_BINS = 240
FINE_INTERVAL_S = 0.001
BULK_LOW = 0.05
BULK_HIGH = 0.95
PHASE_FIELDS = ("setup_s", "bulk_s", "tail_s", "max_idle_gap_s")


def phases_from_bins(interval_s: float, forward: Sequence[float], reverse: Sequence[float]) -> dict | None:
    """Transfer phases from binned bytes, accurate to one bin; ``None`` without forward bytes.

    Bin ``i`` stands for time ``i * interval_s``; the last flow time is the end
    of the last non-empty bin.
    """
    total = sum(forward)
    if total <= 0:
        return None
    active = [index for index in range(max(len(forward), len(reverse)))
              if (forward[index] if index < len(forward) else 0) > 0
              or (reverse[index] if index < len(reverse) else 0) > 0]
    first, last = active[0], active[-1]
    cumulative, bulk_start, bulk_end = 0.0, None, None
    for index, value in enumerate(forward):
        cumulative += value
        if bulk_start is None and cumulative >= BULK_LOW * total:
            bulk_start = index
        if bulk_end is None and cumulative >= BULK_HIGH * total:
            bulk_end = index
            break
    gap, gap_start = 0, None
    for previous, current in zip(active, active[1:]):
        if current - previous - 1 > gap:
            gap, gap_start = current - previous - 1, previous + 1
    assert bulk_start is not None and bulk_end is not None
    return {
        "first_flow_s": first * interval_s,
        "bulk_start_s": bulk_start * interval_s,
        "bulk_end_s": bulk_end * interval_s,
        "last_flow_s": (last + 1) * interval_s,
        "max_idle_gap_start_s": None if gap_start is None else gap_start * interval_s,
        "setup_s": (bulk_start - first) * interval_s,
        "bulk_s": (bulk_end - bulk_start) * interval_s,
        "tail_s": (last + 1 - bulk_end) * interval_s,
        "max_idle_gap_s": gap * interval_s,
    }


def coarsen(interval_s: float, forward: Sequence[float], reverse: Sequence[float],
            max_bins: int = MAX_BINS) -> tuple[float, list[float], list[float]]:
    """Merge adjacent bins by an integer factor so at most ``max_bins`` remain."""
    length = max(len(forward), len(reverse))
    factor = max(1, -(-length // max_bins))

    def merge(series: Sequence[float]) -> list[float]:
        padded = list(series) + [0.0] * (length - len(series))
        return [sum(padded[index:index + factor]) for index in range(0, length, factor)]

    return interval_s * factor, merge(forward), merge(reverse)


def from_bins(interval_s: float, forward: Sequence[float], reverse: Sequence[float],
              forward_lost: Sequence[float] = (), reverse_lost: Sequence[float] = (),
              goodput: Sequence[float] | None = None) -> dict:
    """A timeline document from fine bins: phases at full resolution, bins coarsened for drawing.

    ``*_lost`` hold the bytes of frames that were sent in each bin and then lost;
    ``goodput`` the first-time transfer payload that arrived in each bin.
    """
    phases = phases_from_bins(interval_s, forward, reverse)
    last = max((index for series in (forward, reverse) for index, value in enumerate(series) if value > 0),
               default=-1)
    length = last + 1

    def clip(series: Sequence[float]) -> list[float]:
        return list(series[:length]) + [0.0] * (length - len(series[:length]))

    interval, coarse_forward, coarse_reverse = coarsen(interval_s, clip(forward), clip(reverse))
    _, coarse_forward_lost, coarse_reverse_lost = coarsen(interval_s, clip(forward_lost), clip(reverse_lost))
    coarse_goodput = None if goodput is None else coarsen(interval_s, clip(goodput), ())[1]
    return {"interval_s": interval, "forward_bytes": coarse_forward, "reverse_bytes": coarse_reverse,
            "forward_lost_bytes": coarse_forward_lost, "reverse_lost_bytes": coarse_reverse_lost,
            "goodput_bytes": coarse_goodput, "phases": phases}


def from_captures(sender_capture: Path, receiver_capture: Path, *, sender_ip: str, receiver_ip: str,
                  lost: dict, goodput: Iterable[tuple[int, int]] | None = None) -> dict:
    """The arrival timeline of one lab trial from the captures at both ends of its link.

    Forward bytes are binned when the receiver's capture recorded them, reverse
    bytes when the sender's did, so rates are what the emulated link delivered;
    ``lost`` maps ``forward``/``reverse`` to :class:`~ftlbench.reporting.capture.DirectionLoss`
    and its frames are binned at the time they were sent. ``goodput`` holds
    ``(arrival_ns, bytes)`` of first-time payload at the receiver, or ``None``
    when unknown. Bin 0 starts at the first flow frame either capture recorded
    (``origin_epoch_s``).
    """
    at_sender, _ = flow_frames(sender_capture, sender_ip=sender_ip, receiver_ip=receiver_ip)
    at_receiver, _ = flow_frames(receiver_capture, sender_ip=sender_ip, receiver_ip=receiver_ip)
    starts = [series[0][0] for capture in (at_sender, at_receiver) for series in capture.values() if series]
    origin = min(starts, default=0)
    interval_ns = round(FINE_INTERVAL_S * 1_000_000_000)

    def binned(events) -> list[float]:
        bins: list[float] = []
        for event in events:
            index = max((event[0] - origin) // interval_ns, 0)
            if index >= len(bins):
                bins.extend([0.0] * (index + 1 - len(bins)))
            bins[index] += event[1]
        return bins

    document = from_bins(
        FINE_INTERVAL_S, binned(at_receiver["forward"]), binned(at_sender["reverse"]),
        binned(lost["forward"].lost_times_ns), binned(lost["reverse"].lost_times_ns),
        None if goodput is None else binned(goodput),
    )
    return {**document, "origin_epoch_s": origin / 1_000_000_000 if starts else None}


def deliveries(offered_s: float, files: Iterable[tuple[str, int, float, float | None]], *,
               offered_by_file: Mapping[str, float] | None = None) -> dict:
    """The ``deliveries`` record of a timeline document, in seconds from its origin.

    ``offered_s`` is when the upload adapter started; each file is ``(path,
    size_bytes, delivered_s, first_sent_s)``, where ``delivered_s`` is when the
    whole file became visible at its final path and ``first_sent_s`` when the
    sender sent its first packet (``None`` when the protocol does not reveal it).
    ``offered_by_file`` records scheduled availability on the same clock for
    streaming workloads; without it every file is available at adapter start.
    """
    ordered = sorted(files, key=lambda item: (item[2], item[0]))
    return {"offered_s": offered_s, "files": [
        {"path": path, "size_bytes": size, "delivered_s": delivered, "first_sent_s": first_sent,
         **({"offered_s": offered_by_file[path]} if offered_by_file is not None else {})}
        for path, size, delivered, first_sent in ordered
    ]}


def completion_metrics(record: Mapping[str, Any] | None) -> dict[str, float | None]:
    """Mean and p50/p95/p99 of per-file time from availability to delivery."""
    keys = ("completion_mean_s", "completion_p50_s", "completion_p95_s", "completion_p99_s")
    if not record or not record["files"]:
        return dict.fromkeys(keys)
    times = sorted(item["delivered_s"] - item.get("offered_s", record["offered_s"])
                   for item in record["files"])

    def quantile(probability: float) -> float:
        position = (len(times) - 1) * probability
        lower = int(position)
        upper = min(lower + 1, len(times) - 1)
        return times[lower] + (times[upper] - times[lower]) * (position - lower)

    return dict(zip(keys, (sum(times) / len(times), quantile(0.5), quantile(0.95), quantile(0.99))))


def load_documents(root: Path, rows: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Timeline documents the rows reference, keyed by their run-relative path; unreadable ones are skipped."""
    loaded: dict[str, Any] = {}
    for row in rows:
        relative = row.get("timeline")
        if not isinstance(relative, str) or relative in loaded:
            continue
        try:
            loaded[relative] = json.loads((Path(root) / relative).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
    return loaded


__all__ = ["BULK_HIGH", "BULK_LOW", "FINE_INTERVAL_S", "MAX_BINS", "PHASE_FIELDS", "coarsen", "completion_metrics",
           "deliveries", "from_bins", "from_captures", "load_documents", "phases_from_bins"]
