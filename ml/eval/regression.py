"""CI model regression check: PR AUC of the committed LightGBM on the frozen eval set must not drop
more than TOLERANCE below the recorded baseline. Features only (no package code), so it runs anywhere.

  python -m ml.eval.regression            # check
  python -m ml.eval.regression --record   # record a new baseline after an intentional model change
"""

import json
import sys
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score

ROOT = Path(__file__).resolve().parents[2]
FROZEN = ROOT / "ml/eval/frozen_eval.csv"
BASELINE = ROOT / "ml/eval/regression_baseline.json"
MODEL = ROOT / "ml/models/current"
TOLERANCE = 0.02


def score() -> float:
    df = pd.read_csv(FROZEN)
    names = json.loads((MODEL / "features.json").read_text())
    X = np.column_stack(
        [df[f"f_{n}"].astype(float) if f"f_{n}" in df else np.full(len(df), np.nan) for n in names]
    )
    p = lgb.Booster(model_file=str(MODEL / "lgbm.txt")).predict(X)
    return float(average_precision_score(df.label, p))


def main() -> int:
    pr = score()
    if "--record" in sys.argv:
        BASELINE.write_text(json.dumps({"pr_auc": pr, "n": len(pd.read_csv(FROZEN))}, indent=2))
        print(f"recorded baseline PR AUC {pr:.4f}")
        return 0
    base = json.loads(BASELINE.read_text())["pr_auc"]
    print(f"frozen-set PR AUC {pr:.4f} (baseline {base:.4f}, tolerance {TOLERANCE})")
    if pr < base - TOLERANCE:
        print("FAIL: model regression")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
