"""Compare Criterion runs by implementation and, optionally, against a previous version."""

import argparse
import json
import os
from pathlib import Path
from statistics import median

TARGET = Path(os.environ.get("CARGO_TARGET_DIR", Path(__file__).resolve().parent / "target"))
ROOT = Path(os.environ.get("CRITERION_HOME", TARGET / "criterion"))
GROUPS = {"checksum_cpu": "Internet checksum", "tcp4_cpu": "TCP/IPv4"}
PACKET_GROUPS = {"verify_cpu": "Verification", "parse_cpu": "L1 packet parsing"}
PEERS = ("ip4sum", "internet-checksum", "etherparse", "pnet_packet")


def load_run(name):
    values = {}
    for group in (*GROUPS, *PACKET_GROUPS):
        for path in (ROOT / group).glob(f"*/*/{name}/estimates.json"):
            size, implementation = path.parents[1:3]
            estimate = json.loads(path.read_text())["median"]["point_estimate"]
            case = int(size.name) if group in GROUPS else size.name
            values[group, case, implementation.name] = estimate
    if not values:
        raise SystemExit(f"No Criterion results for {name!r} under {ROOT}")
    return values


def load_samples(names):
    runs = [load_run(name) for name in names]
    if any(run.keys() != runs[0].keys() for run in runs[1:]):
        raise SystemExit("Baseline sets differ. Compare runs with the same benchmark filters.")
    return {key: [run[key] for run in runs] for key in runs[0]}


def time_change(old, new):
    if not old or new is None:
        return "—"
    return f"{(new / median(old) - 1):+.1%}"


def compare(names, before=None):
    samples = load_samples(names)
    previous = load_samples(before) if before else {}
    print(f"Thread CPU ns per call, median of {len(names)} run median(s). Lower is better.")
    if previous:
        print(f"Time changes use {len(before)} earlier run(s). Negative means faster. Unmatched sizes show —.")
    if len(names) > 1:
        print("TW range gives the lowest and highest ThunderWall run medians.")
    if any(group in GROUPS for group, _, _ in samples):
        print("Speedup = fastest external time / ThunderWall time. Above 1 means ThunderWall is faster.")
    for group, title in GROUPS.items():
        sizes = sorted({size for g, size, _ in samples if g == group})
        if not sizes:
            continue
        local = ["thunderwall", "portable"] if group == "checksum_cpu" else ["thunderwall"]
        columns = local if previous else [*local, *PEERS]
        print(f"\n### {title}\n")
        header = ["Bytes"]
        for impl in columns:
            header.extend([f"{impl} before", impl, "Δ time"] if previous else [impl])
        header.extend(["Fastest peer", "Speedup"])
        if len(names) > 1:
            header.append("TW range")
        print("| " + " | ".join(header) + " |")
        print("| " + " | ".join("---" if h == "Fastest peer" else "---:" for h in header) + " |")
        for size in sizes:
            times = {
                impl: median(samples[group, size, impl])
                for impl in (*local, *PEERS) if (group, size, impl) in samples
            }
            peer = min((p for p in PEERS if p in times), key=times.get, default=None)
            ratio = f"{times[peer] / times['thunderwall']:.2f}×" if peer and "thunderwall" in times else "—"
            row = [str(size)]
            for impl in columns:
                current = f"{times[impl]:.2f}" if impl in times else "—"
                if previous:
                    old = previous.get((group, size, impl))
                    row.extend([f"{median(old):.2f}" if old else "—", current, time_change(old, times.get(impl))])
                else:
                    row.append(current)
            row.extend([f"{peer} ({times[peer]:.2f})" if peer else "—", ratio])
            if len(names) > 1:
                tw = samples.get((group, size, "thunderwall"))
                row.append(f"{min(tw):.2f}–{max(tw):.2f}" if tw else "—")
            print("| " + " | ".join(row) + " |")
    for group, title in PACKET_GROUPS.items():
        cases = sorted((family, case) for g, case, family in samples if g == group)
        if not cases:
            continue
        print(f"\n### {title}\n")
        print("| Input | Before | Current | Δ time | TW range |" if previous else "| Input | Current | TW range |")
        print("|---|---:|---:|---:|---:|" if previous else "|---|---:|---:|")
        for family, case in cases:
            key = group, case, family
            times = samples[key]
            current = median(times)
            row = [f"{family}/{case}"]
            if previous:
                old = previous.get(key)
                row.extend([f"{median(old):.2f}" if old else "—", f"{current:.2f}", time_change(old, current)])
            else:
                row.append(f"{current:.2f}")
            row.append(f"{min(times):.2f}–{max(times):.2f}")
            print("| " + " | ".join(row) + " |")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", nargs="*", help="Current saved runs (default: new)")
    parser.add_argument("--before", nargs="+", metavar="RUN", help="Earlier runs to use for time changes")
    args = parser.parse_args()
    compare(args.runs or ["new"], args.before)
