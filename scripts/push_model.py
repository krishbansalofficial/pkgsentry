"""Upload the local production bundle (ml/models/current) to object storage (R2 in production)."""

from pathlib import Path

from pkgsentry_core.config import settings
from pkgsentry_core.storage import ensure_bucket, s3

FILES = ("lgbm.txt", "features.json", "stacker.json", "card.json", "encoder.onnx", "tokenizer.json")

src = Path(settings().model_dir)
ensure_bucket()
for f in FILES:
    if (src / f).exists():
        s3().upload_file(str(src / f), settings().s3_bucket, f"models/current/{f}")
        print("pushed", f)
