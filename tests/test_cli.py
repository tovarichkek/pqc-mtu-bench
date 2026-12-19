import csv
import json

import pytest

from pqcbench import cli


def test_selftest_runs(capsys):
    assert cli.main(["selftest", "--mode", "x25519"]) == 0
    assert "32/32/32 B, key confirmed" in capsys.readouterr().out


def test_cli_bench_then_report(tmp_path):
    directory = tmp_path / "run"
    command = [
        "bench", "--quick", "--mode", "x25519", "--output", str(directory), "--iterations", "3",
    ]
    assert cli.main(command) == 0
    status = json.loads((directory / "environment.json").read_text())
    assert status["runs"] == 2 and status["iterations"] == 3 and status["warmup"] == 3
    assert status["modes"] == ["x25519"]
    assert status["openssl_cryptography"]
    assert cli.main(["report", "--results", str(directory)]) == 0
    with (directory / "summary.csv").open() as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 8
    assert all(row["samples"] == "6" and row["ci95_low_ns"] == "" for row in rows)
    assert cli.main(command) == 1
    assert cli.main(["model", "--output", str(directory)]) == 1


def test_cli_requires_command():
    with pytest.raises(SystemExit):
        cli.main([])
