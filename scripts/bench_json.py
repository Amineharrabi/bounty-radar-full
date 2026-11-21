"""JSON object model (json.load) vs streaming model (ijson) on the 18.8 MB HackerOne scope file.

    python scripts/bench_json.py [path]
"""
from __future__ import annotations

import gc
import json
import sys
import time
import tracemalloc
from pathlib import Path

import ijson

PATH = Path(sys.argv[1] if len(sys.argv) > 1 else "data/cache/hackerone_data.json")


def count_targets(programs) -> tuple[int, int]:
    n_prog = n_tgt = 0
    for p in programs:
        n_prog += 1
        n_tgt += len(p["targets"]["in_scope"])
    return n_prog, n_tgt


def object_model():
    with open(PATH, "rb") as f:
        data = json.load(f)  # whole document in memory
    return count_targets(data)


def streaming_model():
    with open(PATH, "rb") as f:
        return count_targets(ijson.items(f, "item"))  # one program at a time


def measure(fn):
    gc.collect()
    tracemalloc.start()
    t0 = time.perf_counter()
    result = fn()
    dt = time.perf_counter() - t0
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return result, dt, peak


def main():
    if not PATH.exists():
        sys.exit(f"{PATH} not found: run `python -m bounty_radar.pipeline.scope_sync --once` first")
    size = PATH.stat().st_size / 1e6
    print(f"File: {PATH} ({size:.1f} MB), ijson backend: {ijson.backend}")
    print(f"{'model':<26}{'programs':>9}{'targets':>9}{'time (s)':>10}{'peak mem (MB)':>15}")
    for name, fn in (("json.load (object)", object_model), ("ijson.items (streaming)", streaming_model)):
        (n_prog, n_tgt), t, peak = measure(fn)
        print(f"{name:<26}{n_prog:>9}{n_tgt:>9}{t:>10.2f}{peak / 1e6:>15.1f}")


if __name__ == "__main__":
    main()
