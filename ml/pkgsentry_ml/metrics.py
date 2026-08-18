"""Metrics. Headline = PR AUC. Budget metrics use the *live* class prior, not the test-set balance."""

import numpy as np
from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score, roc_curve


def safe_auc(fn, y, s) -> float:
    try:
        return float(fn(y, s)) if len(set(y)) == 2 else float("nan")
    except ValueError:
        return float("nan")


def budget_threshold(
    y: np.ndarray, s: np.ndarray, mal_per_day: float, benign_per_day: float, budget: float = 50
) -> dict:
    """Pick the threshold whose expected alerts/day = TPR*mal_per_day + FPR*benign_per_day is closest to `budget`
    without exceeding it. Precision is computed at the live prior: TPR*M / (TPR*M + FPR*B)."""
    fpr, tpr, thr = roc_curve(y, s)
    alerts = tpr * mal_per_day + fpr * benign_per_day
    ok = np.where(alerts <= budget)[0]
    i = ok[-1] if len(ok) else 0
    t = thr[i] if np.isfinite(thr[i]) else 1.0
    denom = tpr[i] * mal_per_day + fpr[i] * benign_per_day
    return {
        "threshold": float(t),
        "recall": float(tpr[i]),
        "fpr": float(fpr[i]),
        "precision": float(tpr[i] * mal_per_day / denom) if denom > 0 else float("nan"),
        "alerts_per_day": float(alerts[i]),
    }


def reliability(y: np.ndarray, p: np.ndarray, bins: int = 10) -> list[tuple[float, float, int]]:
    edges = np.linspace(0, 1, bins + 1)
    out = []
    for lo, hi in zip(edges[:-1], edges[1:], strict=True):
        m = (p >= lo) & (p < hi if hi < 1 else p <= hi)
        if m.sum():
            out.append((float(p[m].mean()), float(y[m].mean()), int(m.sum())))
    return out


def evaluate(
    y: np.ndarray,
    s: np.ndarray,
    hard_mask: np.ndarray,
    mal_per_day: float,
    benign_per_day: float,
    probabilistic: bool = False,
) -> dict:
    b = budget_threshold(y, s, mal_per_day, benign_per_day)
    hard = s[hard_mask & (y == 0)]
    # FPR resolution of a finite benign test set is ~1/n. At the live prior (~10^5 benign/day) that matters a lot,
    # so also report precision with a rule-of-three upper bound on FPR (95%) when zero FPs are observed.
    n_b = int((y == 0).sum())
    fpr_ub = max(b["fpr"], 3 / n_b) if n_b else float("nan")
    lb_den = b["recall"] * mal_per_day + fpr_ub * benign_per_day
    out = {
        "pr_auc": safe_auc(average_precision_score, y, s),
        "roc_auc": safe_auc(roc_auc_score, y, s),
        "precision@50/day": b["precision"],
        "recall@50/day": b["recall"],
        "precision@50/day_lb": float(b["recall"] * mal_per_day / lb_den) if lb_den > 0 else float("nan"),
        "threshold": b["threshold"],
        "fpr_hard_neg": float((hard >= b["threshold"]).mean()) if len(hard) else float("nan"),
        "brier": float(brier_score_loss(y, np.clip(s, 0, 1))) if probabilistic else float("nan"),
        "n_test": int(len(y)),
        "n_pos": int(y.sum()),
    }
    return out
