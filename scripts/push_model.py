"""Upload the local production bundle (ml/models/current) + a sha256 manifest to object storage."""

import hashlib
import json
from pathlib import Path

from pkgsentry_core.config import settings
from pkgsentry_core.storage import ensure_bucket, s3

FILES = ("lgbm.txt", "features.json", "stacker.json", "card.json", "encoder.onnx", "tokenizer.json")

src = Path(settings().model_dir)
ensure_bucket()
manifest = {f: hashlib.sha256((src / f).read_bytes()).hexdigest() for f in FILES if (src / f).exists()}
for f in manifest:
    s3().upload_file(str(src / f), settings().s3_bucket, f"models/current/{f}")
    print("pushed", f)
s3().put_object(
    Bucket=settings().s3_bucket,
    Key="models/current/manifest.json",
    Body=json.dumps(manifest, indent=2).encode(),
)
print("pushed manifest.json")
