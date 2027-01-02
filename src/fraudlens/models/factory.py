"""Model constructors. Optional dependencies are loaded only when requested."""

from __future__ import annotations

from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from fraudlens.models.compat import logistic_regularization_kwargs


def build_supervised_models(y_train, random_state: int = 42) -> dict[str, object]:
    negative = int((y_train == 0).sum())
    positive = int((y_train == 1).sum())
    if positive == 0:
        raise ValueError("Training labels contain no fraud examples.")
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
        "random_forest": RandomForestClassifier(
            n_estimators=350,
            max_features="sqrt",
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            n_jobs=-1,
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
            scale_pos_weight=negative / positive,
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
            n_estimators=500, num_leaves=31, learning_rate=0.03,
            subsample=0.85, colsample_bytree=0.85, class_weight="balanced",
            n_jobs=-1, random_state=random_state, verbosity=-1,
        )
    except ImportError:
        pass

    try:
        from catboost import CatBoostClassifier
        models["catboost"] = CatBoostClassifier(
            iterations=500, depth=6, learning_rate=0.04,
            loss_function="Logloss", eval_metric="PRAUC",
            auto_class_weights="Balanced", random_seed=random_state,
            thread_count=-1, verbose=False, allow_writing_files=False,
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
        from sklearn.preprocessing import StandardScaler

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
