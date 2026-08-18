"""Run sandbox static analysis over a corpus dir in N parallel sandbox containers.

Usage: python scripts/analyze_corpus.py <work_dir> <manifest_prefix> <shards> [--guarddog] [--fetch]
<work_dir>/<manifest_prefix>.jsonl must exist; it is split into shards.
"""

import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from pkgsentry_worker.sandbox import batch, fetch_batch

work, prefix, shards = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])
guarddog = "--guarddog" in sys.argv
fetch = "--fetch" in sys.argv  # manifest lines are {"url","hash","out"}: download only
lines = (work / f"{prefix}.jsonl").read_text().splitlines()
names = []
for i in range(shards):
    name = f"{prefix}.shard{i}.jsonl"
    (work / name).write_text("\n".join(lines[i::shards]))
    names.append(name)
with ThreadPoolExecutor(shards) as ex:
    run = (
        (lambda n: fetch_batch(work, n))
        if fetch
        else (lambda n: batch(work, n, guarddog=guarddog, cpus="1.5", timeout=12 * 3600))
    )
    for out in ex.map(run, names):
        print(out.strip().splitlines()[-1], flush=True)
