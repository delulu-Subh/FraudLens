"""Model constructors and an explicit registry of supervised candidates.

Optional dependencies are probed lazily. Every supervised candidate is fitted on
the same training partition and evaluated by the shared calibration/validation/test
protocol in :mod:`fraudlens.models.train`.
"""

from __future__ import annotations

from importlib.util import find_spec

from sklearn.ensemble import (
    ExtraTreesClassifier,
    HistGradientBoostingClassifier,
    IsolationForest,
    RandomForestClassifier,
)
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.naive_bayes import GaussianNB
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC

from fraudlens.models.compat import logistic_regularization_kwargs

MODEL_CATALOG = {
    "logistic_regression": {
        "family": "linear_probability",
        "description": "Balanced logistic baseline with calibrated probabilities.",
        "extra": None,
        "module": None,
    },
    "sgd_logistic": {
        "family": "linear_probability",
        "description": "Scalable stochastic-gradient logistic classifier.",
        "extra": None,
        "module": None,
    },
    "linear_svc": {
        "family": "margin_based",
        "description": "Class-weighted linear margin classifier; calibrated after fitting.",
        "extra": None,
        "module": None,
    },
    "gaussian_nb": {
        "family": "generative",
        "description": "Gaussian Naive Bayes reference model.",
        "extra": None,
        "module": None,
    },
    "random_forest": {
        "family": "bagged_trees",
        "description": "Bootstrap-aggregated decision trees with balanced class weights.",
        "extra": None,
        "module": None,
    },
    "extra_trees": {
        "family": "randomized_trees",
        "description": "Extremely randomized trees with balanced class weights.",
        "extra": None,
        "module": None,
    },
    "hist_gradient_boosting": {
        "family": "gradient_boosting",
        "description": "Scikit-learn histogram-based gradient boosting.",
        "extra": None,
        "module": None,
    },
    "xgboost": {
        "family": "gradient_boosting",
        "description": "Regularized histogram-based gradient-boosted trees.",
        "extra": "xgboost",
        "module": "xgboost",
    },
    "lightgbm": {
        "family": "gradient_boosting",
        "description": "Leaf-wise gradient-boosted trees.",
        "extra": "boosting",
        "module": "lightgbm",
    },
    "catboost": {
        "family": "gradient_boosting",
        "description": "Ordered gradient boosting with symmetric trees.",
        "extra": "boosting",
        "module": "catboost",
    },
    "balanced_random_forest": {
        "family": "balanced_bagging",
        "description": "Random forest with class-wise balanced bootstrap sampling.",
        "extra": "imbalanced",
        "module": "imblearn",
    },
}

DEFAULT_BACKTEST_MODELS = (
    "logistic_regression",
    "random_forest",
    "extra_trees",
    "hist_gradient_boosting",
)


def supervised_model_catalog() -> list[dict]:
    """Return candidate families and dependency availability without importing extras."""
    catalog = []
    for name, metadata in MODEL_CATALOG.items():
        module = metadata["module"]
        if module is None:
            available = True
        else:
            try:
                available = find_spec(module) is not None
            except (ImportError, ModuleNotFoundError, ValueError):
                available = False
        catalog.append({
            "name": name,
            "family": metadata["family"],
            "description": metadata["description"],
            "optional_extra": metadata["extra"],
            "available": bool(available),
        })
    return catalog


def build_supervised_models(y_train, random_state: int = 42) -> dict[str, object]:
    negative = int((y_train == 0).sum())
    positive = int((y_train == 1).sum())
    if positive == 0 or negative == 0:
        raise ValueError("Training labels must contain both legitimate and fraud examples.")
    class_ratio = negative / positive

    models: dict[str, object] = {
        "logistic_regression": Pipeline(
            steps=[
                ("scaler", StandardScaler()),
                (
                    "classifier",
                    LogisticRegression(
                        **logistic_regularization_kwargs(1.0),
                        class_weight="balanced",
                        max_iter=2_000,
                        solver="liblinear",
                        random_state=random_state,
                    ),
                ),
            ]
        ),
        "sgd_logistic": Pipeline(
            steps=[
                ("scaler", StandardScaler()),
                (
                    "classifier",
                    SGDClassifier(
                        loss="log_loss",
                        penalty="l2",
                        alpha=1e-4,
                        class_weight="balanced",
                        max_iter=2_500,
                        tol=1e-4,
                        average=True,
                        random_state=random_state,
                    ),
                ),
            ]
        ),
        "linear_svc": Pipeline(
            steps=[
                ("scaler", StandardScaler()),
                (
                    "classifier",
                    LinearSVC(
                        C=0.5,
                        class_weight="balanced",
                        dual="auto",
                        max_iter=10_000,
                        random_state=random_state,
                    ),
                ),
            ]
        ),
        "gaussian_nb": GaussianNB(var_smoothing=1e-8),
        "random_forest": RandomForestClassifier(
            n_estimators=350,
            max_features="sqrt",
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=random_state,
        ),
        "extra_trees": ExtraTreesClassifier(
            n_estimators=300,
            max_features="sqrt",
            min_samples_leaf=2,
            class_weight="balanced",
            n_jobs=-1,
            random_state=random_state,
        ),
        "hist_gradient_boosting": HistGradientBoostingClassifier(
            max_iter=250,
            learning_rate=0.06,
            max_leaf_nodes=31,
            l2_regularization=1.0,
            class_weight="balanced",
            early_stopping=False,
            random_state=random_state,
        ),
    }

    try:
        from xgboost import XGBClassifier

        models["xgboost"] = XGBClassifier(
            n_estimators=450,
            max_depth=4,
            learning_rate=0.04,
            subsample=0.85,
            colsample_bytree=0.85,
            reg_lambda=2.0,
            min_child_weight=3,
            scale_pos_weight=class_ratio,
            objective="binary:logistic",
            eval_metric="aucpr",
            tree_method="hist",
            n_jobs=-1,
            random_state=random_state,
        )
    except ImportError:
        pass

    try:
        from lightgbm import LGBMClassifier

        models["lightgbm"] = LGBMClassifier(
            n_estimators=500,
            num_leaves=31,
            learning_rate=0.03,
            subsample=0.85,
            colsample_bytree=0.85,
            class_weight="balanced",
            n_jobs=-1,
            random_state=random_state,
            verbosity=-1,
        )
    except ImportError:
        pass

    try:
        from catboost import CatBoostClassifier

        models["catboost"] = CatBoostClassifier(
            iterations=500,
            depth=6,
            learning_rate=0.04,
            loss_function="Logloss",
            eval_metric="PRAUC",
            auto_class_weights="Balanced",
            random_seed=random_state,
            thread_count=-1,
            verbose=False,
            allow_writing_files=False,
        )
    except ImportError:
        pass

    try:
        from imblearn.ensemble import BalancedRandomForestClassifier

        models["balanced_random_forest"] = BalancedRandomForestClassifier(
            n_estimators=300,
            max_features="sqrt",
            min_samples_leaf=2,
            sampling_strategy="all",
            replacement=True,
            bootstrap=False,
            n_jobs=-1,
            random_state=random_state,
        )
    except ImportError:
        pass

    return models


def build_isolation_forest(
    contamination: float = 0.002, random_state: int = 42
) -> IsolationForest:
    return IsolationForest(
        n_estimators=300,
        contamination=contamination,
        max_samples="auto",
        n_jobs=-1,
        random_state=random_state,
    )


class ReconstructionAutoencoder:
    """Small MLP autoencoder with shared standardization for inputs and targets."""

    def __init__(self, random_state: int = 42):
        from sklearn.neural_network import MLPRegressor

        self.random_state = random_state
        self.scaler = StandardScaler()
        self.estimator = MLPRegressor(
            hidden_layer_sizes=(24, 10, 24),
            activation="relu",
            solver="adam",
            alpha=1e-4,
            learning_rate_init=8e-4,
            max_iter=250,
            early_stopping=True,
            validation_fraction=0.12,
            n_iter_no_change=15,
            random_state=random_state,
        )

    def fit(self, X, y=None):
        scaled = self.scaler.fit_transform(X)
        self.estimator.fit(scaled, scaled)
        return self

    def reconstruction_error(self, X):
        scaled = self.scaler.transform(X)
        reconstructed = self.estimator.predict(scaled)
        return ((scaled - reconstructed) ** 2).mean(axis=1)

    def predict(self, X):
        """Return reconstructed values in original feature units."""
        scaled = self.scaler.transform(X)
        reconstructed = self.estimator.predict(scaled)
        return self.scaler.inverse_transform(reconstructed)


def build_reconstruction_model(random_state: int = 42):
    """Build an MLP autoencoder trained on legitimate transactions only."""
    return ReconstructionAutoencoder(random_state=random_state)
