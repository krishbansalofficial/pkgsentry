"""Download the model bundle from object storage into MODEL_DIR, verified and swapped in atomically.

Every file must match the sha256 in manifest.json (written by push_model.py), otherwise nothing is
installed. Note: whoever can write the bucket controls the model; keep bucket write credentials off the
worker (it only needs read).
"""

import hashlib
import json
import shutil
import sys
import tempfile
from pathlib import Path

from pkgsentry_core.config import settings
from pkgsentry_core.storage import s3

FILES = ("lgbm.txt", "features.json", "stacker.json", "card.json", "encoder.onnx", "tokenizer.json")
OPTIONAL = {"encoder.onnx", "tokenizer.json"}  # a LightGBM-only bundle is valid


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> int:
    s = settings()
    s.assert_production_safe()
    dest = Path(s.model_dir)
    tmp = Path(tempfile.mkdtemp(prefix="model-", dir=dest.parent if dest.parent.exists() else None))
    try:
        s3().download_file(s.s3_bucket, "models/current/manifest.json", str(tmp / "manifest.json"))
        manifest = json.loads((tmp / "manifest.json").read_text())
        for f in FILES:
            if f not in manifest:
                if f in OPTIONAL:
                    continue
                raise SystemExit(f"manifest missing required file {f}")
            s3().download_file(s.s3_bucket, f"models/current/{f}", str(tmp / f))
            if sha256(tmp / f) != manifest[f]:
                raise SystemExit(f"sha256 mismatch for {f}; refusing to install bundle")
        old = dest.with_name(dest.name + ".old")
        shutil.rmtree(old, ignore_errors=True)
        if dest.exists():
            dest.rename(old)
        tmp.rename(dest)
        shutil.rmtree(old, ignore_errors=True)
        print("installed model bundle", json.loads((dest / "card.json").read_text())["version"])
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
