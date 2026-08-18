"""Model training: LightGBM (Model 1), encoder (Model 2), stacked + isotonic ensemble."""

import json
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression

from . import dataset

LGB_PARAMS = {
    "objective": "binary",
    "learning_rate": 0.05,
    "num_leaves": 31,
    "min_data_in_leaf": 20,
    "feature_fraction": 0.8,
    "bagging_fraction": 0.8,
    "bagging_freq": 1,
    "lambda_l2": 1.0,
    "verbose": -1,
    "seed": 0,
    "deterministic": True,
    "num_threads": 8,
}


def logit(p: np.ndarray) -> np.ndarray:
    p = np.clip(p, 1e-6, 1 - 1e-6)
    return np.log(p / (1 - p))


def train_lgbm(train: pd.DataFrame, calib: pd.DataFrame, cols: list[str]) -> lgb.Booster:
    dtr = lgb.Dataset(dataset.X(train, cols), train.label.to_numpy(), feature_name=cols)
    dca = lgb.Dataset(dataset.X(calib, cols), calib.label.to_numpy(), reference=dtr)
    return lgb.train(
        LGB_PARAMS,
        dtr,
        num_boost_round=2000,
        valid_sets=[dca],
        callbacks=[lgb.early_stopping(100, verbose=False)],
    )


def fit_stacker(member_probs: list[np.ndarray], y: np.ndarray, use_encoder: bool) -> dict:
    z = np.column_stack([logit(p) for p in member_probs])
    lr = LogisticRegression(C=1.0).fit(z, y)
    raw = lr.predict_proba(z)[:, 1]
    iso = IsotonicRegression(out_of_bounds="clip", y_min=0, y_max=1).fit(raw, y)
    return {
        "coef": lr.coef_[0].tolist(),
        "intercept": float(lr.intercept_[0]),
        "iso_x": iso.X_thresholds_.tolist(),
        "iso_y": iso.y_thresholds_.tolist(),
        "use_encoder": use_encoder,
    }


def apply_stacker(st: dict, member_probs: list[np.ndarray]) -> np.ndarray:
    from .serve import calibrate

    return calibrate(st, np.column_stack([logit(p) for p in member_probs]))


def save_bundle(dest: Path, booster: lgb.Booster, cols: list[str], stacker: dict, card: dict) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    booster.save_model(str(dest / "lgbm.txt"))
    # serving builds features without the "f_" prefix used in the training table
    (dest / "features.json").write_text(json.dumps([c[2:] for c in cols]))
    (dest / "stacker.json").write_text(json.dumps(stacker))
    (dest / "card.json").write_text(json.dumps(card, indent=2, default=str))
