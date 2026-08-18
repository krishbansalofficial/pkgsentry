"""Copy selected Datadog sample zips out of the blobless clone without `git checkout`.

The zips stay AES-encrypted (password "infected") and are never opened on the host;
the sandbox analyzer is the only thing that decrypts them.
Usage: python scripts/fetch_datadog.py [repo_dir] [selected_list] [out_dir]
"""

import re
import subprocess
import sys
from pathlib import Path

repo = Path(sys.argv[1] if len(sys.argv) > 1 else "data/raw/datadog")
selected = Path(sys.argv[2] if len(sys.argv) > 2 else "data/raw/datadog_selected.txt")
out = Path(sys.argv[3] if len(sys.argv) > 3 else "data/raw/datadog_zips")

want = {line.strip() for line in selected.read_text().splitlines() if line.strip()}
tree = subprocess.run(
    ["git", "-C", str(repo), "ls-tree", "-r", "HEAD"], capture_output=True, text=True, check=True
)  # noqa: S603, S607  # fixed argv, local git
oids = {}
for line in tree.stdout.splitlines():
    meta, path = line.split("\t", 1)
    if path in want:
        oids[path] = meta.split()[2]


def safe(path: str) -> Path:
    # Windows rejects trailing dots/spaces and some chars in path components.
    return out / "/".join(re.sub(r'[<>:"|?*]', "_", p).rstrip(". ") or "_" for p in path.split("/"))


todo = [(p, o) for p, o in oids.items() if not safe(p).exists()]
print(f"{len(oids)} selected, {len(todo)} to write", flush=True)
proc = subprocess.Popen(
    ["git", "-C", str(repo), "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE
)  # noqa: S603, S607
for i, (path, oid) in enumerate(todo):
    proc.stdin.write(f"{oid}\n".encode())
    proc.stdin.flush()
    header = proc.stdout.readline().split()
    size = int(header[2])
    data = proc.stdout.read(size)
    proc.stdout.read(1)
    dest = safe(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    if i % 500 == 0:
        print(i, flush=True)
proc.stdin.close()
proc.wait()
print("done", flush=True)
