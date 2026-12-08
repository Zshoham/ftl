"""What the two captures of one Trial say about the wire, from one pass over each.

The namespaces Lab host captures at both ends of the link. :func:`observe_wire`
reads the sender's capture once, then the receiver's, and returns everything
derived from them together: per-direction attempts and losses
(:func:`~ftlbench.reporting.capture.link_loss`), goodput, duplicate payload and
each file's first send (:class:`~ftlbench.reporting.goodput.DeliveryScan`), and
the timeline document (:func:`~ftlbench.reporting.timeline.from_frames`). The
order those need (the sender's segments before the receiver's; loss and goodput
before the timeline) is kept here, not by callers.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from ftlbench.reporting.capture import flow_frames, link_loss
from ftlbench.reporting.goodput import Decoder, DeliveryScan, WireDelivery
from ftlbench.reporting.timeline import from_frames


@dataclass(frozen=True, slots=True)
class WireObservation:
    """``loss`` maps ``forward``/``reverse`` to ``DirectionLoss`` and ``other_frames`` to the count of
    captured frames, in either capture, that are not sender/receiver IP traffic."""

    loss: Mapping[str, Any]
    delivery: WireDelivery
    timeline: dict


def observe_wire(sender_capture: Path, receiver_capture: Path, *, sender_ip: str, receiver_ip: str,
                 decoder: Decoder, until_epoch_s: float | None = None) -> WireObservation:
    """Read both captures once each; ``decoder`` is one fresh goodput decoder for this Trial.

    ``until_epoch_s`` is when the link had delivered or dropped every frame sent
    before it (see :func:`~ftlbench.reporting.capture.link_loss`). Raises
    :class:`~ftlbench.reporting.capture.CaptureError` for an unreadable capture.
    """
    endpoints = {"sender_ip": sender_ip, "receiver_ip": receiver_ip}
    scan = DeliveryScan(decoder)
    at_sender, other_sender = flow_frames(sender_capture, **endpoints, on_segment=scan.sent)
    at_receiver, other_receiver = flow_frames(receiver_capture, **endpoints, on_segment=scan.received)
    delivery = scan.result()
    del scan, decoder  # decoder state (per-stream coverage, per-symbol tables) need not outlive the scan
    loss = {**link_loss(at_sender, at_receiver, until_epoch_s=until_epoch_s),
            "other_frames": other_sender + other_receiver}
    timeline = from_frames(at_sender, at_receiver, lost=loss, goodput=delivery.goodput)
    return WireObservation(loss, delivery, timeline)


__all__ = ["WireObservation", "observe_wire"]
