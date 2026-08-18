"""Evaluation splits. No random splits for headline numbers.

OOD rows (OSV records outside Datadog) never enter any training set; they are their own test set.
Every split also carves a calibration slice out of its training data for the stacker + isotonic fit.
"""

from dataclasses import dataclass

import numpy as np
import pandas as pd


@dataclass
class Split:
    name: str
    train: pd.DataFrame
    calib: pd.DataFrame
    test: pd.DataFrame
    note: str = ""


def _calib_by_time(train: pd.DataFrame, frac: float = 0.2) -> tuple[pd.DataFrame, pd.DataFrame]:
    cut = train["date"].quantile(1 - frac)
    return train[train.date < cut], train[train.date >= cut]


def _calib_by_campaign(
    train: pd.DataFrame, frac: float = 0.2, seed: int = 0
) -> tuple[pd.DataFrame, pd.DataFrame]:
    rng = np.random.default_rng(seed)
    camps = train["campaign"].unique()
    held = set(rng.choice(camps, size=int(len(camps) * frac), replace=False))
    m = train["campaign"].isin(held)
    return train[~m], train[m]


def time_split(df: pd.DataFrame, quantile: float = 0.75) -> Split:
    """Train on everything before date X, test on everything after (X = 75th pct of malware dates)."""
    base = df[~df.is_ood]
    cut = base.loc[base.label == 1, "date"].quantile(quantile).normalize()
    train, test = base[base.date < cut], base[base.date >= cut]
    # a malicious campaign that started before X must not leak its later members into training
    test_camps = set(test.loc[test.label == 1, "campaign"])
    train = train[~train.campaign.isin(test_camps) | (train.label == 0)]
    tr, ca = _calib_by_time(train)
    return Split("time", tr, ca, test, f"train < {cut.date()} <= test")


def campaign_split(df: pd.DataFrame, frac: float = 0.25, seed: int = 7) -> Split:
    base = df[~df.is_ood]
    rng = np.random.default_rng(seed)
    camps = base["campaign"].unique()
    held = set(rng.choice(camps, size=int(len(camps) * frac), replace=False))
    m = base.campaign.isin(held)
    tr, ca = _calib_by_campaign(base[~m], seed=seed)
    return Split("campaign", tr, ca, base[m], f"{len(held)} of {len(camps)} campaigns held out")


def cross_ecosystem(df: pd.DataFrame, train_eco: str) -> Split:
    base = df[~df.is_ood]
    test_eco = "pypi" if train_eco == "npm" else "npm"
    tr, ca = _calib_by_campaign(base[base.ecosystem == train_eco])
    return Split(
        f"cross:{train_eco}->{test_eco}",
        tr,
        ca,
        base[base.ecosystem == test_eco],
        f"train {train_eco}, test {test_eco}",
    )


def ood_split(df: pd.DataFrame) -> Split:
    """Train on all Datadog-era data; test = OSV MAL packages outside Datadog + benign after the time cutoff."""
    t = time_split(df)
    benign_test = t.test[t.test.label == 0]
    test = pd.concat([df[df.is_ood], benign_test])
    return Split("ood", t.train, t.calib, test, "OSV MAL records not in Datadog vs post-cutoff benign")


def all_splits(df: pd.DataFrame) -> list[Split]:
    return [
        time_split(df),
        campaign_split(df),
        cross_ecosystem(df, "npm"),
        cross_ecosystem(df, "pypi"),
        ood_split(df),
    ]


def monthly(test: pd.DataFrame) -> list[tuple[str, pd.DataFrame]]:
    """Drift: month-by-month windows of a time-split test set."""
    out = []
    for period, g in test.groupby(test.date.dt.to_period("M")):
        if g.label.sum() >= 10 and (g.label == 0).sum() >= 10:
            out.append((str(period), g))
    return out
