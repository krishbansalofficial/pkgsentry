import math

import numpy as np
import pandas as pd

from pkgsentry_ml import baselines, dataset, metrics, reasons, splits
from pkgsentry_ml.features import typosquat, vector
from pkgsentry_ml.serve import Scorer, calibrate


def test_typosquat_signals():
    assert typosquat.features("colourama", "pypi")["_ts_target"] == "colorama"
    assert typosquat.features("lodahs", "npm")["ts_kbd"] <= 1.0
    assert typosquat.features("requests-py", "pypi")["ts_affix"] == 1
    assert typosquat.features("@evil/lodash", "npm")["ts_scope_squat"] == 1
    assert typosquat.features("@evil/lodash", "npm")["ts_sep_swap"] == 0


def test_keyboard_distance():
    assert typosquat.keyboard_distance("abc", "abc") == 0
    assert typosquat.keyboard_distance("qwe", "qwr") == 0.5
    assert typosquat.keyboard_distance("qwe", "qwp") == 1.0
    assert typosquat.keyboard_distance("ab", "ba") == 1.0


def test_manifest_features():
    f = vector.manifest_features(
        "left-pad",
        {
            "name": "left-pad",
            "version": "99.0.0",
            "repository": "https://github.com/x/left-pad",
            "description": "pad",
        },
    )
    assert (
        f["repo_is_github"] == 1
        and f["repo_name_sim"] == 1.0
        and f["version_inflated"] == 1
        and f["manifest_name_mismatch"] == 0
    )
    assert vector.manifest_features("a", {"name": "b"})["manifest_name_mismatch"] == 1
    assert math.isnan(vector.manifest_features("a", {})["repo_name_sim"])


def test_registry_context():
    meta = {
        "maintainers": ["mallory"],
        "prev_maintainers": ["alice"],
        "publisher": "mallory",
        "version_index": 3,
        "package_created": "2020-01-01T00:00:00Z",
        "this_version_time": "2020-01-11T00:00:00Z",
        "prev_version_time": "2020-01-10T00:00:00Z",
        "scripts": {},
        "repository": "https://github.com/alice/x",
    }
    c = vector.context("npm", meta, {"features": {"n_install_hooks": 1}})
    assert (
        c["new_maintainer"] == 1
        and c["maintainers_replaced"] == 1
        and c["publisher_not_prev_maintainer"] == 1
    )
    assert c["package_age_days"] == 10 and c["days_since_prev_version"] == 1
    assert c["manifest_confusion"] == 1
    assert c["repo_owner_is_maintainer"] == 0


def test_baselines_monotone():
    assert baselines.install_hook({"has_install_hook": 1}) == 1
    assert baselines.install_hook_network(
        {"has_install_hook": 1, "install_network": 2}
    ) > baselines.install_hook_network({"has_install_hook": 1})
    assert baselines.typosquat_only({"ts_lev": 1}) > baselines.typosquat_only({"ts_lev": 3})
    assert baselines.combined({"has_install_hook": 1, "n_exfil_endpoints": 2}) > baselines.combined({})


def test_reasons_formatting():
    rs = reasons.from_contributions(
        {"n_eval": 0.4, "ts_lev": 0.2, "desc_len": -0.1}, {"n_eval": 3, "ts_lev": 1, "_ts_target": "lodash"}
    )
    assert (
        [r["feature"] for r in rs] == ["n_eval", "ts_lev"]
        and "(lodash)" in rs[1]["text"]
        and "3 call sites" in rs[0]["text"]
    )
    assert reasons.from_context({"manifest_confusion": 1})[0]["context"] is True


def test_calibrate_monotone_and_tiebreak():
    st = {"coef": [1.0], "intercept": 0.0, "iso_x": [0.0, 0.5, 1.0], "iso_y": [0.0, 1.0, 1.0]}
    p = calibrate(st, np.array([[-3.0], [0.0], [2.0], [3.0]]))
    assert np.all(np.diff(p) > 0) and p.min() >= 0 and p.max() <= 1


def test_budget_threshold_uses_live_prior():
    y = np.array([1] * 50 + [0] * 1000)
    s = np.r_[np.linspace(0.9, 1, 50), np.linspace(0, 0.8, 1000)]
    b = metrics.budget_threshold(y, s, mal_per_day=10, benign_per_day=10_000)
    assert b["recall"] == 1.0 and b["alerts_per_day"] <= 50 and b["precision"] == 1.0
    m = metrics.evaluate(y, s, np.zeros_like(y, bool), 10, 10_000)
    assert m["precision@50/day_lb"] < m["precision@50/day"]


def _toy_df():
    rows = []
    for i in range(40):
        rows.append(
            {
                "label": i % 2,
                "date": pd.Timestamp("2024-01-01") + pd.Timedelta(days=i * 10),
                "campaign": f"c{i // 4}" if i % 2 else f"b{i}",
                "ecosystem": "npm" if i < 20 else "pypi",
                "is_ood": False,
                "is_hard": False,
            }
        )
    return pd.DataFrame(rows)


def test_time_split_no_leakage():
    sp = splits.time_split(_toy_df())
    assert sp.train.date.max() < sp.test.date.min()
    assert not set(sp.train[sp.train.label == 1].campaign) & set(sp.test[sp.test.label == 1].campaign)


def test_campaign_split_disjoint():
    sp = splits.campaign_split(_toy_df())
    assert not set(sp.train.campaign) & set(sp.test.campaign)
    assert not set(sp.calib.campaign) & set(sp.test.campaign)


def test_cross_ecosystem():
    sp = splits.cross_ecosystem(_toy_df(), "npm")
    assert set(sp.train.ecosystem) == {"npm"} and set(sp.test.ecosystem) == {"pypi"}


def test_dsu():
    d = dataset.DSU(4)
    d.union(0, 1)
    d.union(2, 3)
    assert d.find(0) == d.find(1) and d.find(0) != d.find(2)


def test_heuristic_scorer_without_model(tmp_path):
    s = Scorer(tmp_path)
    out = s.score(
        "npm", "x", {}, {"features": {"has_install_hook": 1, "n_exfil_endpoints": 1}, "manifest": {}}
    )
    assert s.version == "heuristic-v0" and 0 < out.score < 1 and out.reasons
