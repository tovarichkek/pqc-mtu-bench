import csv

import pytest

from pqcbench.report import build_channel, generate, read_measurements


def test_strict_channel_identifies_overflow_by_message():
    rows = build_channel([])
    strict = {
        (row["mtu"], row["mode"]): row
        for row in rows
        if row["profile"] == "constrained" and row["policy"] == "strict"
    }
    assert len(rows) == 7 * 2 * 4 * 3
    assert strict[576, "x25519"]["feasible"]
    assert strict[1500, "x25519+ml-kem-768"]["feasible"]
    assert strict[1500, "ml-kem-1024"]["oversize_messages"] == "M1+M2"
    rejected = strict[576, "x25519+ml-kem-768"]
    assert rejected["oversize_messages"] == "M1+M2"
    assert rejected["m3_required_datagrams"] == 1
    assert rejected["required_datagrams"] == 7
    assert rejected["network_ms"] is None
    assert not rejected["feasible"]


def test_link_includes_third_message_and_stops_only_between_segments():
    rows = build_channel([{"mode": "x25519+ml-kem-768", "op": "handshake", "median_ns": 350_000}])
    selected = {
        row["policy"]: row for row in rows
        if row["mtu"] == 576 and row["profile"] == "constrained"
        and row["mode"] == "x25519+ml-kem-768"
    }
    batch = selected["batch"]
    assert batch["payload_bytes"] == 2368
    assert batch["required_ip_bytes"] == 2564
    assert batch["propagation_ms"] == pytest.approx(300)
    assert batch["network_ms"] == pytest.approx(382.188)
    assert batch["m3_network_ms"] == pytest.approx(101.94)
    assert batch["total_estimate_ms"] == pytest.approx(382.538)
    assert selected["stop-and-wait"]["wait_ms"] == pytest.approx(800)


def test_model_report_has_no_fabricated_computation_times(tmp_path):
    generate(tmp_path, model_only=True)
    with (tmp_path / "channel.csv").open() as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 168
    assert all(row["compute_median_ms"] == row["total_estimate_ms"] == "" for row in rows)
    assert "x25519+ml-kem-1024" in (tmp_path / "report.md").read_text()
    assert "<svg" in (tmp_path / "channel.svg").read_text()


def test_report_rejects_incomplete_raw_data(tmp_path):
    from pqcbench.bench import run_bench
    from pqcbench.modes import make_mode

    directory = tmp_path / "data"
    run_bench((make_mode("x25519"),), directory, runs=1, iterations=2, warmup=0)
    path = directory / "raw.csv"
    lines = path.read_text().splitlines()
    path.write_text("\n".join(lines[:-1]) + "\n")
    with pytest.raises(ValueError, match="incomplete raw data"):
        read_measurements(directory)
