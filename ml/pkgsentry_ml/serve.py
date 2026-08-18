"""CPU inference used by the worker: LightGBM + ONNX encoder -> stacker -> isotonic calibration.

Falls back to the Baseline-B heuristic when no trained model is present, so ingestion can run first.
"""

import json
import math
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import numpy as np

from . import baselines, reasons
from .features import vector

MAX_LEN = 512


@dataclass
class Scored:
    score: float
    model_version: str
    reasons: list[dict]
    features: dict = field(default_factory=dict)


def _logit(p: np.ndarray) -> np.ndarray:
    p = np.clip(p, 1e-6, 1 - 1e-6)
    return np.log(p / (1 - p))


def calibrate(st: dict, z: np.ndarray) -> np.ndarray:
    """Stacked logistic regression over member logits, then the isotonic map (piecewise linear)."""
    raw = 1 / (1 + np.exp(-(z @ np.array(st["coef"]) + st["intercept"])))
    # isotonic is a step function; a tiny monotone term breaks its ties so ranking keeps full resolution
    eps = 1e-6
    return (
        np.interp(raw, st["iso_x"], st["iso_y"]) * (1 - eps) + eps * raw
    )  # stays in [0, 1], strictly monotone


class Encoder:
    """ONNX-exported code encoder (fine-tuned UniXcoder) on CPU."""

    def __init__(self, model_dir: Path):
        import onnxruntime as ort
        from tokenizers import Tokenizer

        self.tok = Tokenizer.from_file(str(model_dir / "tokenizer.json"))
        self.tok.enable_truncation(MAX_LEN)
        self.tok.enable_padding(length=None)
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 2
        self.sess = ort.InferenceSession(
            str(model_dir / "encoder.onnx"), opts, providers=["CPUExecutionProvider"]
        )

    def proba(self, texts: list[str]) -> np.ndarray:
        enc = self.tok.encode_batch([t or "<empty>" for t in texts])
        ids = np.array([e.ids for e in enc], dtype=np.int64)
        mask = np.array([e.attention_mask for e in enc], dtype=np.int64)
        logits = self.sess.run(None, {"input_ids": ids, "attention_mask": mask})[0]
        e = np.exp(logits - logits.max(1, keepdims=True))
        return (e / e.sum(1, keepdims=True))[:, 1]

    def line_attributions(self, text: str, k: int = 5) -> list[dict]:
        """Occlusion attribution at line granularity: drop each line, measure the score change."""
        lines = text.splitlines()
        cand = [i for i, ln in enumerate(lines) if ln.strip() and not ln.startswith("// FILE:")][:48]
        if not cand:
            return []
        base = self.proba([text])[0]
        variants = ["\n".join(ln for j, ln in enumerate(lines) if j != i) for i in cand]
        drops = base - self.proba(variants)
        top = np.argsort(-drops)[:k]
        return [
            {"line": lines[cand[i]][:300], "attribution": round(float(drops[i]), 4)}
            for i in top
            if drops[i] > 0.005
        ]


class Scorer:
    def __init__(self, model_dir: str | Path | None):
        self.dir = Path(model_dir) if model_dir else None
        self.ok = bool(self.dir and (self.dir / "lgbm.txt").exists())
        if not self.ok:
            self.version = "heuristic-v0"
            return
        import lightgbm as lgb

        assert self.dir is not None  # self.ok implies a model dir
        self.booster = lgb.Booster(model_file=str(self.dir / "lgbm.txt"))
        self.feature_names: list[str] = json.loads((self.dir / "features.json").read_text())
        # plain JSON (no pickle): {"coef": [...], "intercept": b, "iso_x": [...], "iso_y": [...], "use_encoder": bool}
        self.stacker = json.loads((self.dir / "stacker.json").read_text())
        self.encoder = (
            Encoder(self.dir)
            if (self.dir / "encoder.onnx").exists() and self.stacker.get("use_encoder")
            else None
        )
        self.version = json.loads((self.dir / "card.json").read_text())["version"]

    def matrix(self, rows: list[dict]) -> np.ndarray:
        return np.array(
            [[math.nan if (v := r.get(n)) is None else float(v) for n in self.feature_names] for r in rows],
            dtype=np.float64,
        )

    def score(self, ecosystem: str, name: str, registry_meta: dict, sandbox_result: dict) -> Scored:
        f = vector.build(ecosystem, name, sandbox_result)
        ctx = vector.context(ecosystem, registry_meta, sandbox_result)
        stored = {k: v for k, v in f.items() if not (isinstance(v, float) and math.isnan(v))} | {
            "_context": ctx
        }
        if not self.ok:
            s = baselines.combined(f)
            contribs = {
                k: float(v)
                for k, v in f.items()
                if k in reasons.TEMPLATES
                and isinstance(v, int | float)
                and v
                and not k.startswith(("ts_lev", "ts_kbd", "desc", "has_", "n_files", "repo"))
            }
            return Scored(
                s, self.version, reasons.from_contributions(contribs, f) + reasons.from_context(ctx), stored
            )

        X = self.matrix([f])
        p_lgb = np.asarray(self.booster.predict(X))
        z = [_logit(p_lgb)]
        enc_p = None
        if self.encoder is not None:
            enc_p = self.encoder.proba([sandbox_result.get("code_text", "")])
            z.append(_logit(enc_p))
        s = float(calibrate(self.stacker, np.column_stack(z))[0])

        shap = self.booster.predict(X, pred_contrib=True)[0][:-1]  # TreeSHAP; last column is the bias
        contribs = dict(zip(self.feature_names, shap.tolist(), strict=True))
        rs = reasons.from_contributions(contribs, f)
        if enc_p is not None and enc_p[0] > 0.5:
            rs.insert(
                0,
                {
                    "feature": "encoder",
                    "text": reasons.describe("encoder", enc_p[0]),
                    "weight": round(float(enc_p[0]), 4),
                },
            )
        stored["_shap"] = {k: round(v, 5) for k, v in sorted(contribs.items(), key=lambda x: -abs(x[1]))[:15]}
        stored["_lgbm_p"] = float(p_lgb[0])
        if enc_p is not None:
            stored["_encoder_p"] = float(enc_p[0])
            if s >= 0.5 and self.encoder is not None:
                stored["_token_attributions"] = self.encoder.line_attributions(
                    sandbox_result.get("code_text", "")
                )
        return Scored(s, self.version, rs + reasons.from_context(ctx), stored)


@lru_cache
def scorer() -> Scorer:
    from pkgsentry_core.config import settings

    return Scorer(settings().model_dir)
