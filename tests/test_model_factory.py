from __future__ import annotations

import numpy as np
import pandas as pd

from fraudlens.models.factory import (
    MODEL_CATALOG,
    build_supervised_models,
    supervised_model_catalog,
)


def make_training_data():
    rng = np.random.default_rng(72)
    labels = np.tile([0, 0, 0, 0, 1], 40)
    signal = labels * 2.5 + rng.normal(0.0, 0.7, size=len(labels))
    return (
        pd.DataFrame({
            "signal": signal,
            "amount": rng.lognormal(mean=3.0, sigma=0.8, size=len(labels)),
            "velocity": rng.poisson(lam=2.0, size=len(labels)).astype(float),
        }),
        labels,
    )


def test_supervised_registry_includes_complementary_core_algorithm_families():
    expected = {
        "logistic_regression",
        "sgd_logistic",
        "linear_svc",
        "gaussian_nb",
        "random_forest",
        "extra_trees",
        "hist_gradient_boosting",
    }
    assert expected.issubset(MODEL_CATALOG)
    catalog = {item["name"]: item for item in supervised_model_catalog()}
    assert expected.issubset(catalog)
    assert catalog["extra_trees"]["family"] == "randomized_trees"
    assert catalog["hist_gradient_boosting"]["family"] == "gradient_boosting"
    assert catalog["balanced_random_forest"]["optional_extra"] == "imbalanced"


def test_core_supervised_candidates_fit_and_emit_finite_class_one_scores():
    X, y = make_training_data()
    candidates = build_supervised_models(y, random_state=31)
    core_names = {
        "logistic_regression",
        "sgd_logistic",
        "linear_svc",
        "gaussian_nb",
        "random_forest",
        "extra_trees",
        "hist_gradient_boosting",
    }
    assert core_names.issubset(candidates)

    for name in sorted(core_names):
        model = candidates[name]
        model.fit(X, y)
        if hasattr(model, "predict_proba"):
            scores = model.predict_proba(X)[:, 1]
        else:
            scores = model.decision_function(X)
        scores = np.asarray(scores, dtype=float)
        assert scores.shape == (len(X),), name
        assert np.isfinite(scores).all(), name


def test_optional_algorithms_are_visible_with_explicit_install_extras():
    catalog = {item["name"]: item for item in supervised_model_catalog()}
    assert catalog["xgboost"]["optional_extra"] == "xgboost"
    assert catalog["lightgbm"]["optional_extra"] == "boosting"
    assert catalog["catboost"]["optional_extra"] == "boosting"
    assert catalog["balanced_random_forest"]["optional_extra"] == "imbalanced"
    assert all(isinstance(catalog[name]["available"], bool) for name in (
        "xgboost", "lightgbm", "catboost", "balanced_random_forest"
    ))
