"""Rebuild statistics, network estimates and report artifacts from raw data."""

from __future__ import annotations

import csv
import json
from collections import defaultdict
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from xml.sax.saxutils import escape

from .channel import Link
from .modes import MODES
from .stats import median_interval_95, summarize

MTUS = (1500, 576)
PROFILES = (
    ("fast", 100e6, 0.020),
    ("lan", 10e6, 0.050),
    ("wan", 1e6, 0.100),
    ("constrained", 250e3, 0.200),
)


def read_measurements(directory: Path) -> tuple[dict, list[dict]]:
    env = json.loads((directory / "environment.json").read_text(encoding="utf-8"))
    if env.get("schema") != 2:
        raise ValueError("expected schema 2 measurements")
    series = {tuple(item) for item in env["series"]}
    runs = env["runs"]
    iterations = env["iterations"]
    groups: dict[tuple[str, str, int], list[int]] = defaultdict(list)
    with (directory / "raw.csv").open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            key = (row["mode"], row["op"])
            run, iteration, duration = (int(row[col]) for col in ("run", "iteration", "ns"))
            if key not in series or not 1 <= run <= runs or duration < 0:
                raise ValueError(f"unexpected raw sample: {row}")
            samples = groups[row["mode"], row["op"], run]
            if iteration != len(samples) + 1 or iteration > iterations:
                raise ValueError(f"unexpected sample index: {row}")
            samples.append(duration)

    summaries = []
    for mode, op in sorted(series):
        batches = [groups[mode, op, run] for run in range(1, runs + 1)]
        if any(len(batch) != iterations for batch in batches):
            raise ValueError(f"incomplete raw data for {mode}/{op}")
        run_medians = [median(batch) for batch in batches]
        pooled = summarize([duration for batch in batches for duration in batch])
        interval = median_interval_95(run_medians)
        summaries.append({
            "mode": mode,
            "op": op,
            "runs": runs,
            "samples": pooled.n,
            "median_ns": median(run_medians),
            "iqr_ns": pooled.iqr_ns,
            "p95_ns": pooled.p95_ns,
            "stdev_ns": pooled.stdev_ns,
            "ci95_low_ns": interval[0] if interval else None,
            "ci95_high_ns": interval[1] if interval else None,
        })
    return env, summaries


def build_channel(crypto: list[dict]) -> list[dict]:
    full = {row["mode"]: row for row in crypto if row["op"] == "handshake"}
    rows = []
    for mode in MODES:
        timing = full.get(mode.name, {})
        measured_ns = timing.get("median_ns")
        for mtu in MTUS:
            for profile, bitrate, rtt in PROFILES:
                for policy in ("batch", "stop-and-wait", "strict"):
                    link = Link(mtu, bitrate, rtt, stop_and_wait=policy == "stop-and-wait")
                    sizes = mode.message_sizes
                    plans = [link.plan(size) for size in sizes]
                    oversize = [f"M{i}" for i, plan in enumerate(plans, 1) if plan.frame_count > 1]
                    feasible = policy != "strict" or not oversize
                    # A strict rejection still exposes the packets the message would need.
                    network = link.handshake(sizes)
                    network_ms = network.total_s * 1000 if feasible else None
                    compute_ms = measured_ns / 1e6 if measured_ns is not None else None
                    total_ms = (
                        network_ms + compute_ms
                        if network_ms is not None and compute_ms is not None
                        else None
                    )
                    row = {
                        "mode": mode.name,
                        "mtu": mtu,
                        "profile": profile,
                        "policy": policy,
                        "bitrate_bps": bitrate,
                        "rtt_ms": rtt * 1000,
                        "payload_capacity": link.payload_capacity,
                        "single_packet_each": not oversize,
                        "oversize_messages": "+".join(oversize),
                        "feasible": feasible,
                        "payload_bytes": sum(sizes),
                        "required_datagrams": sum(plan.frame_count for plan in plans),
                        "required_ip_bytes": sum(plan.wire_bytes for plan in plans),
                        "serialization_ms": network.serialization_s * 1000 if feasible else None,
                        "processing_ms": network.processing_s * 1000 if feasible else None,
                        "propagation_ms": network.propagation_s * 1000 if feasible else None,
                        "wait_ms": network.wait_s * 1000 if feasible else None,
                        "network_ms": network_ms,
                        "compute_median_ms": compute_ms,
                        "total_estimate_ms": total_ms,
                    }
                    for i, (plan, flight) in enumerate(zip(plans, network.flights, strict=True), 1):
                        row.update({
                            f"m{i}_bytes": plan.payload_bytes,
                            f"m{i}_required_datagrams": plan.frame_count,
                            f"m{i}_required_ip_bytes": plan.wire_bytes,
                            f"m{i}_network_ms": flight.total_s * 1000 if feasible else None,
                        })
                    rows.append(row)
    return rows


def write_csv(path: Path, rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def display(value: float | None) -> str:
    return "—" if value is None else f"{value:.3f}".replace(".", ",")


def packet_counts(row: dict) -> str:
    return "+".join(str(row[f"m{i}_required_datagrams"]) for i in (1, 2, 3))


def render_markdown(env: dict, crypto: list[dict], rows: list[dict]) -> str:
    lines = [
        "# Результаты бенчмарка обмена ключами",
        "",
        "Канал IPv4/UDP, 250 кбит/с, RTT 200 мс. Основная таблица использует отправку "
        "сегментов без ожидания подтверждений между ними.",
        "",
        "| Режим | MTU | M1 / M2 / M3, байт | Пакеты M1+M2+M3 | IP-байт | "
        "Сообщения больше пакета | Канал M1 / M2 / M3, мс | Канал всего, мс | Вычисления, мс | Суммарная оценка, мс |",
        "|---|---:|---:|---:|---:|---|---:|---:|---:|---:|",
    ]
    for row in rows:
        if row["profile"] != "constrained" or row["policy"] != "batch":
            continue
        sizes = " / ".join(str(row[f"m{i}_bytes"]) for i in (1, 2, 3))
        flights = " / ".join(display(row[f"m{i}_network_ms"]) for i in (1, 2, 3))
        lines.append(
            f"| {row['mode']} | {row['mtu']} | {sizes} | {packet_counts(row)} | "
            f"{row['required_ip_bytes']} | {row['oversize_messages'] or '—'} | "
            f"{flights} | {display(row['network_ms'])} | {display(row['compute_median_ms'])} | "
            f"{display(row['total_estimate_ms'])} |"
        )
    lines += [
        "",
        "«—» в столбце вычислений означает, что для режима в этом наборе нет замеров.",
        "При запрете разбиения допустимы строки без сообщений больше пакета.",
        "",
        "![Расчётное время передачи трёх сообщений при двух MTU](channel.svg)",
        "",
        "В [channel.csv](channel.csv) приведены остальные профили, "
        "режим stop-and-wait, запрет сегментации и расчёт времени по каждому сообщению.",
        "",
    ]
    if crypto:
        if env.get("implementation") == "node-reference":
            stack = f"Node.js {env['node']}, OpenSSL {env['openssl']} (сравнительный прогон)"
        else:
            stack = f"`cryptography` {env['cryptography']}, {env['openssl_cryptography']}"
        lines += [
            "## Вычислительные измерения",
            "",
            f"Стенд — {env['cpu']}, {stack}. "
            f"Прогонов: {env['runs']}, повторов в прогоне: {env['iterations']}.",
            "",
        ]
        if "liboqs" in env:
            lines.extend((f"`liboqs` {env['liboqs']}, `liboqs-python` {env['liboqs_python']}.", ""))
        lines += [
            "Медиана рассчитана по медианам прогонов. IQR и p95 рассчитаны по объединённым замерам.",
            "Доверительный интервал 95% относится к медиане между прогонами.",
            "",
            "| Режим | Операция | Медиана, мкс | IQR, мкс | p95, мкс | ДИ 95%, мкс |",
            "|---|---|---:|---:|---:|---:|",
        ]
        for row in crypto:
            values = [display(row[key] / 1000) for key in ("median_ns", "iqr_ns", "p95_ns")]
            low, high = row["ci95_low_ns"], row["ci95_high_ns"]
            ci = f"{display(low / 1000)}–{display(high / 1000)}" if low is not None else "—"
            lines.append(f"| {row['mode']} | {row['op']} | {' | '.join(values)} | {ci} |")
        lines += ["", "[Сырые измерения](raw.csv) · [Агрегаты](summary.csv) · [Окружение](environment.json)"]
    return "\n".join(lines) + "\n"


def render_chart(rows: list[dict]) -> str:
    selected = {
        (row["mode"], row["mtu"]): row["network_ms"]
        for row in rows
        if row["profile"] == "constrained" and row["policy"] == "batch"
    }
    left, top, width, row_height = 205, 70, 450, 49
    height = top + len(MODES) * row_height + 15
    scale = width / max(selected.values())
    elements = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="740" height="{height}" '
        f'viewBox="0 0 740 {height}" role="img" aria-labelledby="title">',
        '<title id="title">Расчётное сетевое время при MTU 1500 и 576</title>',
        '<rect width="100%" height="100%" fill="white"/>',
        '<g font-family="sans-serif" font-size="12" fill="#152635">',
        '<text x="16" y="24" font-size="17" font-weight="bold">Время канала, мс</text>',
        '<text x="16" y="44">IPv4/UDP · 250 кбит/с · RTT 200 мс</text>',
        '<rect x="490" y="31" width="12" height="12" fill="#326eaa"/>',
        '<text x="508" y="42">MTU 1500</text>',
        '<rect x="603" y="31" width="12" height="12" fill="#925124"/>',
        '<text x="621" y="42">MTU 576</text>',
    ]
    for i, mode in enumerate(MODES):
        y = top + i * row_height
        elements.append(f'<text x="16" y="{y + 19}">{escape(mode.name)}</text>')
        for j, (mtu, color) in enumerate(zip(MTUS, ("#326eaa", "#925124"), strict=True)):
            value = selected[mode.name, mtu]
            bar_width = value * scale
            bar_y = y + 16 * j
            elements.extend((
                f'<rect x="{left}" y="{bar_y}" width="{bar_width:.2f}" height="12" fill="{color}"/>',
                f'<text x="{left + bar_width + 7:.2f}" y="{bar_y + 11}">{display(value)}</text>',
            ))
    return "\n".join([*elements, "</g>", "</svg>", ""])


def generate(directory: Path, *, model_only: bool = False) -> None:
    env, crypto = ({}, []) if model_only else read_measurements(directory)
    rows = build_channel(crypto)
    directory.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".report-", dir=directory) as temporary:
        stage = Path(temporary)
        names = ["channel.csv", "channel.svg", "report.md"]
        if crypto:
            write_csv(stage / "summary.csv", crypto)
            names.insert(0, "summary.csv")
        write_csv(stage / "channel.csv", rows)
        (stage / "channel.svg").write_text(render_chart(rows), encoding="utf-8")
        (stage / "report.md").write_text(render_markdown(env, crypto, rows), encoding="utf-8")
        for name in names:
            (stage / name).replace(directory / name)
