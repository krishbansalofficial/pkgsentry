"""Download the model bundle (models/current/*) from object storage into MODEL_DIR. Pair: push_model.py."""

from pathlib import Path

from pkgsentry_core.config import settings
from pkgsentry_core.storage import s3

FILES = ("lgbm.txt", "features.json", "stacker.json", "card.json", "encoder.onnx", "tokenizer.json")


def main() -> None:
    dest = Path(settings().model_dir)
    dest.mkdir(parents=True, exist_ok=True)
    for f in FILES:
        s3().download_file(settings().s3_bucket, f"models/current/{f}", str(dest / f))
        print("pulled", f)


if __name__ == "__main__":
    main()
