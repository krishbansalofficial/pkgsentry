"""Manifest for the Datadog corpus. Metadata comes from the path only; zips stay encrypted on host."""

import json
import re
from pathlib import Path

root = Path("data/raw")
rows = []
for z in sorted((root / "datadog_zips/samples").rglob("*.zip")):
    rel = z.relative_to(root / "datadog_zips/samples").parts  # eco/cat/name.../version/file.zip
    eco, cat, version = rel[0], rel[1], rel[-2]
    name = "/".join(rel[2:-2])
    if name.startswith("@"):  # datadog encodes "@scope/pkg" as "@scope@pkg"
        name = "@" + name[1:].replace("@", "/", 1)
    m = re.match(r"(\d{4}-\d{2}-\d{2})-", z.name)
    rows.append(
        {
            "in": z.relative_to(root).as_posix(),
            "out": f"out/datadog/{eco}/{cat}/{z.stem}.json.z",
            "ecosystem": eco,
            "category": cat,
            "name": name,
            "version": version,
            "date": m.group(1) if m else None,
            "label": 1,
            "source": "datadog",
        }
    )
(root / "datadog.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
print(len(rows), rows[0], rows[-1], sep="\n")
