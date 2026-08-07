#!/usr/bin/env python3
"""Welch fixed-vs-random TVLA analyzer for physical trace CSV files."""

import argparse
import csv
import json
import math
from pathlib import Path


def stats(rows: list[list[float]], sample: int) -> tuple[float, float]:
    mean = sum(row[sample] for row in rows) / len(rows)
    variance = sum((row[sample] - mean) ** 2 for row in rows) / (len(rows) - 1)
    return mean, variance


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("traces", type=Path, help="CSV: class,sample_0,...")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--threshold", type=float, default=4.5)
    args = parser.parse_args()

    fixed: list[list[float]] = []
    random: list[list[float]] = []
    with args.traces.open(newline="", encoding="utf-8") as source:
        for record in csv.reader(source):
            if not record or record[0].lower() in {"class", "label"}:
                continue
            destination = fixed if record[0].lower() == "fixed" else random
            destination.append([float(value) for value in record[1:]])
    if len(fixed) < 2 or len(random) < 2:
        raise SystemExit("need at least two fixed and two random traces")
    samples = len(fixed[0])
    if samples == 0 or any(len(row) != samples for row in fixed + random):
        raise SystemExit("trace lengths must be equal and non-zero")

    maximum = 0.0
    maximum_sample = 0
    for sample in range(samples):
        fixed_mean, fixed_variance = stats(fixed, sample)
        random_mean, random_variance = stats(random, sample)
        denominator = math.sqrt(fixed_variance / len(fixed) + random_variance / len(random))
        t_value = 0.0 if denominator == 0 and fixed_mean == random_mean else (
            math.inf if denominator == 0 else (fixed_mean - random_mean) / denominator
        )
        if abs(t_value) > maximum:
            maximum = abs(t_value)
            maximum_sample = sample
    report = {
        "method": "Welch fixed-vs-random TVLA",
        "fixed_traces": len(fixed),
        "random_traces": len(random),
        "samples_per_trace": samples,
        "threshold": args.threshold,
        "max_abs_t": maximum if math.isfinite(maximum) else "Infinity",
        "max_sample": maximum_sample,
        "passed": maximum <= args.threshold,
        "claim_boundary": "necessary screening evidence, not proof of DPA/CPA resistance",
    }
    rendered = json.dumps(report, indent=2, allow_nan=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
