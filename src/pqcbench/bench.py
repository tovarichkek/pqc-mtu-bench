"""Sequential microbenchmark with immutable raw-data runs."""

from __future__ import annotations

import csv
import json
import platform
import random
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import Callable

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend

from . import __version__
from .modes import Mode, x25519_exchange, x25519_keypair
from .oqs_backend import load_oqs

RUNS = 21
ITERATIONS = 400
WARMUP = 20
SEED = 2026
SCHEMA = 2
RAW_FIELDS = ("mode", "op", "run", "iteration", "ns")


@dataclass(frozen=True)
class Series:
    mode: str
    op: str
    fn: Callable[[], object]


def environment(
    modes: tuple[Mode, ...], runs: int, iterations: int, warmup: int, seed: int
) -> dict[str, object]:
    cpu = platform.processor() or platform.machine()
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    oqs_meta = {}
    if any(mode.kem for mode in modes):
        oqs = load_oqs()
        oqs_meta = {"liboqs": oqs.oqs_version(), "liboqs_python": oqs.oqs_python_version()}
    return {
        "schema": SCHEMA,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "platform": platform.platform(),
        "python": sys.version,
        "cpu": cpu,
        "openssl_cryptography": backend.openssl_version_text(),
        "cryptography": cryptography.__version__,
        "pqcbench": __version__,
        "modes": [mode.name for mode in modes],
        "runs": runs,
        "iterations": iterations,
        "warmup": warmup,
        "seed": seed,
        **oqs_meta,
    }


def build_series(modes: tuple[Mode, ...]) -> list[Series]:
    series = [Series("control", "timer_baseline", lambda: None)]
    if any(mode.uses_x25519 for mode in modes):
        key, _ = x25519_keypair()
        _, peer = x25519_keypair()
        series.extend((
            Series("x25519", "keygen_and_public", x25519_keypair),
            Series("x25519", "dh_exchange", partial(x25519_exchange, key, peer)),
        ))
    # Shared primitive series are measured once per ML-KEM parameter set.
    kems = dict.fromkeys(mode.kem for mode in modes if mode.kem is not None)
    for kem in kems:
        public_key, secret_key = kem.keygen()
        ciphertext, _ = kem.encapsulate(public_key)
        series.extend((
            Series(kem.name.lower(), "kem_keygen", kem.keygen),
            Series(kem.name.lower(), "kem_encaps", partial(kem.encapsulate, public_key)),
            Series(kem.name.lower(), "kem_decaps", partial(kem.decapsulate, secret_key, ciphertext)),
        ))
    for mode in modes:
        client, hello = mode.client_hello()
        server, reply = mode.server_flight(hello)
        _, confirmation = mode.client_finish(client, reply)
        mode.server_finish(server, confirmation)
        series.extend((
            Series(mode.name, "client_hello", mode.client_hello),
            Series(mode.name, "server_flight", partial(mode.server_flight, hello)),
            Series(mode.name, "client_finish", partial(mode.client_finish, client, reply)),
            Series(mode.name, "server_finish", partial(mode.server_finish, server, confirmation)),
            Series(mode.name, "handshake", mode.handshake),
        ))
    return series


def run_bench(
    modes: tuple[Mode, ...],
    output: Path,
    *,
    runs: int = RUNS,
    iterations: int = ITERATIONS,
    warmup: int = WARMUP,
    seed: int = SEED,
) -> None:
    if not modes or runs < 1 or iterations < 1 or warmup < 0:
        raise ValueError("select modes, positive runs and iterations, and non-negative warmup")
    if output.exists():
        raise FileExistsError(f"{output} already exists; select a new benchmark directory")

    env = environment(modes, runs, iterations, warmup, seed)
    series = build_series(modes)
    env["series"] = [[item.mode, item.op] for item in series]
    rng = random.Random(seed)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".pqcbench-", dir=output.parent) as staging:
        root = Path(staging)
        with (root / "raw.csv").open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(RAW_FIELDS)
            clock = time.perf_counter_ns
            for run in range(1, runs + 1):
                rng.shuffle(series)
                for item in series:
                    for _ in range(warmup):
                        item.fn()
                    samples = []
                    for _ in range(iterations):
                        start = clock()
                        item.fn()
                        samples.append(clock() - start)
                    writer.writerows(
                        (item.mode, item.op, run, i, ns)
                        for i, ns in enumerate(samples, start=1)
                    )
                print(f"run {run}/{runs}", file=sys.stderr)
        (root / "environment.json").write_text(
            json.dumps(env, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        root.rename(output)
