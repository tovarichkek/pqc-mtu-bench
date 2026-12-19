"""Packet-level model of a size-constrained channel.

The model is deliberately simple and deterministic: it accounts for
per-datagram headers, MTU-limited message segmentation, serialisation delay, per-packet
processing, propagation and - when the link is configured as stop-and-wait -
one extra round trip per additional segment.  It does not model loss,
jitter, congestion control or retransmissions.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

# IP and UDP headers per independent datagram, in bytes.
HEADER_PRESETS: dict[str, int] = {
    "ipv4_udp": 20 + 8,
    "ipv6_udp": 40 + 8,
}

DEFAULT_PER_PACKET_S = 20e-6


class ChannelError(ValueError):
    """Invalid channel configuration."""


class InfeasibleLink(RuntimeError):
    """A message does not fit and fragmentation is forbidden."""


@dataclass(frozen=True)
class FramePlan:
    mtu: int
    header_preset: str
    overhead: int
    payload_capacity: int
    frames: tuple[int, ...]
    fragment_allowed: bool

    @property
    def feasible(self) -> bool:
        return self.fragment_allowed or len(self.frames) <= 1

    @property
    def frame_count(self) -> int:
        return len(self.frames)

    @property
    def payload_bytes(self) -> int:
        return sum(self.frames)

    @property
    def wire_bytes(self) -> int:
        return self.payload_bytes + self.overhead * self.frame_count


@dataclass(frozen=True)
class FlightBreakdown:
    frames: int
    wire_bytes: int
    serialization_s: float
    processing_s: float
    propagation_s: float
    wait_s: float
    total_s: float


@dataclass(frozen=True)
class HandshakeBreakdown:
    flights: tuple[FlightBreakdown, ...]
    compute_s: float
    serialization_s: float
    processing_s: float
    propagation_s: float
    wait_s: float
    total_s: float


def frame_plan(
    msg_len: int,
    mtu: int,
    header_preset: str = "ipv4_udp",
    *,
    fragment_allowed: bool = True,
) -> FramePlan:
    """Split a message into MTU-sized frames.

    The plan is returned even when fragmentation is forbidden, so callers can
    report how many frames would have been needed; ``feasible`` tells whether
    the link accepts the message.
    """
    if msg_len <= 0:
        raise ChannelError("message length must be positive")
    if header_preset not in HEADER_PRESETS:
        raise ChannelError(f"unknown header preset: {header_preset}")
    overhead = HEADER_PRESETS[header_preset]
    capacity = mtu - overhead
    if capacity <= 0:
        raise ChannelError(
            f"MTU {mtu} is too small for {header_preset} headers ({overhead} bytes)"
        )
    count = (msg_len + capacity - 1) // capacity
    frames = tuple(
        min(capacity, msg_len - i * capacity) for i in range(count)
    )
    return FramePlan(
        mtu=mtu,
        header_preset=header_preset,
        overhead=overhead,
        payload_capacity=capacity,
        frames=frames,
        fragment_allowed=fragment_allowed,
    )


@dataclass(frozen=True)
class Link:
    mtu: int
    bitrate_bps: float
    rtt_s: float
    header_preset: str = "ipv4_udp"
    per_packet_s: float = DEFAULT_PER_PACKET_S
    fragment_allowed: bool = True
    stop_and_wait: bool = False

    def __post_init__(self) -> None:
        if self.mtu <= 0:
            raise ChannelError("mtu must be positive")
        if not math.isfinite(self.bitrate_bps) or self.bitrate_bps <= 0:
            raise ChannelError("bitrate must be positive")
        if not math.isfinite(self.rtt_s) or self.rtt_s < 0:
            raise ChannelError("rtt must be non-negative")
        if self.header_preset not in HEADER_PRESETS:
            raise ChannelError(f"unknown header preset: {self.header_preset}")
        if self.payload_capacity <= 0:
            raise ChannelError("MTU must exceed the IP and UDP headers")
        if not math.isfinite(self.per_packet_s) or self.per_packet_s < 0:
            raise ChannelError("per-packet time must be non-negative")

    @property
    def payload_capacity(self) -> int:
        return self.mtu - HEADER_PRESETS[self.header_preset]

    def plan(self, msg_len: int) -> FramePlan:
        return frame_plan(
            msg_len,
            self.mtu,
            self.header_preset,
            fragment_allowed=self.fragment_allowed,
        )

    def flight(self, msg_len: int) -> FlightBreakdown:
        plan = self.plan(msg_len)
        if not plan.feasible:
            raise InfeasibleLink(
                f"{msg_len} bytes need {plan.frame_count} frames of "
                f"{plan.payload_capacity} bytes, fragmentation is forbidden"
            )
        serialization = serialization_time(plan.wire_bytes, self.bitrate_bps)
        processing = plan.frame_count * self.per_packet_s
        propagation = self.rtt_s / 2.0
        wait = 0.0
        if self.stop_and_wait and plan.frame_count > 1:
            wait = (plan.frame_count - 1) * self.rtt_s
        return FlightBreakdown(
            frames=plan.frame_count,
            wire_bytes=plan.wire_bytes,
            serialization_s=serialization,
            processing_s=processing,
            propagation_s=propagation,
            wait_s=wait,
            total_s=serialization + processing + propagation + wait,
        )

    def handshake(
        self,
        message_lengths: tuple[int, ...],
        compute_s: float = 0.0,
    ) -> HandshakeBreakdown:
        if not message_lengths:
            raise ChannelError("handshake must contain at least one message")
        if not math.isfinite(compute_s) or compute_s < 0:
            raise ChannelError("compute time must be non-negative")
        flights = tuple(self.flight(length) for length in message_lengths)
        serialization = sum(flight.serialization_s for flight in flights)
        processing = sum(flight.processing_s for flight in flights)
        propagation = sum(flight.propagation_s for flight in flights)
        wait = sum(flight.wait_s for flight in flights)
        return HandshakeBreakdown(
            flights=flights,
            compute_s=compute_s,
            serialization_s=serialization,
            processing_s=processing,
            propagation_s=propagation,
            wait_s=wait,
            total_s=compute_s + serialization + processing + propagation + wait,
        )


def serialization_time(nbytes: int, bitrate_bps: float) -> float:
    """Time to put ``nbytes`` on the wire at ``bitrate_bps``."""
    if not math.isfinite(bitrate_bps) or bitrate_bps <= 0:
        raise ChannelError("bitrate must be positive")
    return nbytes * 8.0 / bitrate_bps
