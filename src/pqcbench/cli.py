"""Command-line interface for the handshake benchmark and channel model."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .modes import MODE_NAMES, make_mode


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pqcbench", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    bench = commands.add_parser("bench", help="measure cryptographic operations and the three-message exchange")
    bench.add_argument("--mode", choices=MODE_NAMES, action="append", help="repeat to select modes; default: all")
    bench.add_argument("--output", type=Path, default=Path("results/v2"), help="new run directory")
    bench.add_argument("--runs", type=int, help="default: 21")
    bench.add_argument("--iterations", type=int, help="default: 400")
    bench.add_argument("--warmup", type=int, help="default: 20")
    bench.add_argument("--seed", type=int, default=2026, help="seed for ordering timing blocks")
    bench.add_argument("--quick", action="store_true", help="smoke run with 2 runs of 20 iterations")

    selftest = commands.add_parser("selftest", help="establish and confirm a key in each selected mode")
    selftest.add_argument("--mode", choices=MODE_NAMES, action="append")

    report = commands.add_parser("report", help="aggregate raw measurements and generate the report")
    report.add_argument("--results", type=Path, default=Path("results/v2"))

    model = commands.add_parser("model", help="generate channel estimates without a benchmark run")
    model.add_argument("--output", type=Path, default=Path("results/model"))

    args = parser.parse_args(argv)
    try:
        if args.command in ("selftest", "bench"):
            names = tuple(dict.fromkeys(args.mode or MODE_NAMES))
            modes = tuple(make_mode(name) for name in names)
            if args.command == "selftest":
                for mode in modes:
                    sizes = tuple(map(len, mode.handshake()))
                    if sizes != mode.message_sizes:
                        raise RuntimeError(f"{mode.name}: unexpected sizes {sizes}")
                    print(f"{mode.name}: M1/M2/M3 = {'/'.join(map(str, sizes))} B, key confirmed")
                return 0

            from .bench import ITERATIONS, RUNS, WARMUP, run_bench

            run_bench(
                modes,
                args.output,
                runs=args.runs if args.runs is not None else (2 if args.quick else RUNS),
                iterations=args.iterations if args.iterations is not None else (20 if args.quick else ITERATIONS),
                warmup=args.warmup if args.warmup is not None else (3 if args.quick else WARMUP),
                seed=args.seed,
            )
            print(f"raw measurements: {args.output}")
            return 0

        from .report import generate

        if args.command == "model":
            if (args.output / "raw.csv").exists():
                raise ValueError("select an output directory separate from raw measurements")
            generate(args.output, model_only=True)
            print(f"channel estimates: {args.output}")
        else:
            generate(args.results)
            print(f"report: {args.results / 'report.md'}")
        return 0
    except (OSError, RuntimeError, ValueError, ImportError) as error:
        print(f"pqcbench: {error}", file=sys.stderr)
        return 1
