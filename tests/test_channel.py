from __future__ import annotations


import pytest

from pqcbench.channel import (
    HEADER_PRESETS,
    ChannelError,
    InfeasibleLink,
    Link,
    frame_plan,
    serialization_time,
)


def test_payload_capacity():
    assert frame_plan(100, 1500).payload_capacity == 1472
    assert frame_plan(100, 576).payload_capacity == 548
    assert HEADER_PRESETS["ipv4_udp"] == 28
    assert HEADER_PRESETS["ipv6_udp"] == 48


@pytest.mark.parametrize(
    "msg_len,frames",
    [(548, 1), (549, 2), (1184, 3), (1088, 2), (1216, 3), (1120, 3)],
)
def test_frame_counts_at_576(msg_len, frames):
    plan = frame_plan(msg_len, 576)
    assert plan.frame_count == frames
    assert plan.payload_bytes == msg_len
    assert max(plan.frames) <= plan.payload_capacity


def test_frames_fit_at_1500():
    for length in (32, 1088, 1184, 1120, 1216):
        plan = frame_plan(length, 1500)
        assert plan.frame_count == 1
        assert plan.feasible


def test_strict_link_rejects_oversized_message():
    plan = frame_plan(1184, 576, fragment_allowed=False)
    assert plan.frame_count == 3
    assert not plan.feasible
    link = Link(mtu=576, bitrate_bps=1e6, rtt_s=0.1, fragment_allowed=False)
    with pytest.raises(InfeasibleLink):
        link.flight(1184)
    assert link.flight(32).frames == 1


def test_stop_and_wait_adds_round_trips():
    link = Link(
        mtu=576,
        bitrate_bps=1e6,
        rtt_s=0.2,
        stop_and_wait=True,
        per_packet_s=0.0,
    )
    flight = link.flight(1216)
    assert flight.frames == 3
    assert flight.wait_s == pytest.approx(2 * 0.2)
    pipelined = Link(
        mtu=576,
        bitrate_bps=1e6,
        rtt_s=0.2,
        stop_and_wait=False,
        per_packet_s=0.0,
    ).flight(1216)
    assert pipelined.wait_s == 0.0


def test_serialization_matches_bytes_and_rate():
    assert serialization_time(125_000, 1e6) == pytest.approx(1.0)
    assert serialization_time(1216, 250e3) == pytest.approx(0.038912)


def test_handshake_breakdown_sums_components():
    link = Link(mtu=1500, bitrate_bps=1e6, rtt_s=0.1, per_packet_s=0.0)
    hs = link.handshake((1216, 1120, 32), compute_s=0.0002)
    assert hs.total_s == pytest.approx(
        hs.compute_s + hs.serialization_s + hs.propagation_s + hs.wait_s
    )
    assert hs.propagation_s == pytest.approx(0.15)
    assert [flight.frames for flight in hs.flights] == [1, 1, 1]


def test_header_preset_changes_capacity():
    ipv6 = frame_plan(1184, 576, "ipv6_udp")
    assert ipv6.payload_capacity == 528
    assert ipv6.frame_count == 3


def test_invalid_configuration():
    with pytest.raises(ChannelError):
        frame_plan(0, 576)
    with pytest.raises(ChannelError):
        frame_plan(10, 20)
    with pytest.raises(ChannelError):
        Link(mtu=576, bitrate_bps=0, rtt_s=0.1)
    with pytest.raises(ChannelError):
        Link(mtu=576, bitrate_bps=1e6, rtt_s=0.1, header_preset="wifi")
