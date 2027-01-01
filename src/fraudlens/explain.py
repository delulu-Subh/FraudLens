"""Optional SHAP explanations for one or more scored transactions."""

from __future__ import annotations

import numpy as np
import pandas as pd


def explain_with_shap(
    model,
    model_name: str,
    X: pd.DataFrame,
    background: pd.DataFrame | None = None,
    max_background: int = 100,
) -> pd.DataFrame:
    """Return feature attributions for the model's actual scoring function.

    `background` should be a reference sample drawn from the training period.
    """
    try:
        import shap
    except ImportError as exc:
        raise RuntimeError("SHAP is optional. Install it with `pip install -e '.[explain]'`.") from exc

    background_frame = background if background is not None else X
    background_frame = background_frame[X.columns].sample(
        min(len(background_frame), max_background), random_state=42
    )
    estimator = model
    explain_X = X.copy()

    if hasattr(model, "named_steps") and "classifier" in model.named_steps:
        scaler = model.named_steps["scaler"]
        estimator = model.named_steps["classifier"]
        explain_X = pd.DataFrame(scaler.transform(X), columns=X.columns, index=X.index)
        scaled_background = pd.DataFrame(
            scaler.transform(background_frame), columns=X.columns, index=background_frame.index
        )
        explainer = shap.LinearExplainer(estimator, scaled_background)
        explanation = explainer(explain_X)
    elif model_name in {"random_forest", "xgboost"}:
        explainer = shap.TreeExplainer(estimator, data=background_frame)
        explanation = explainer(X)
    elif model_name == "isolation_forest":
        def score_function(values):
            batch = pd.DataFrame(values, columns=X.columns)
            return -model.decision_function(batch)

        explainer = shap.Explainer(score_function, background_frame)
        explanation = explainer(X)
    elif model_name == "mlp_autoencoder":
        def score_function(values):
            batch = pd.DataFrame(values, columns=X.columns)
            return model.reconstruction_error(batch)

        explainer = shap.Explainer(score_function, background_frame)
        explanation = explainer(X)
    else:
        explainer = shap.Explainer(estimator.predict, background_frame)
        explanation = explainer(X)

    values = np.asarray(explanation.values)
    if values.ndim == 3:
        values = values[:, :, -1]
    output = []
    for row_index, row in enumerate(values):
        for feature_index, feature in enumerate(X.columns):
            output.append(
                {
                    "row": int(row_index),
                    "feature": str(feature),
                    "shap_value": float(row[feature_index]),
                    "direction": "increases_model_score" if row[feature_index] > 0 else "decreases_model_score",
                }
            )
    return pd.DataFrame(output).sort_values(
        ["row", "shap_value"],
        key=lambda column: column.abs() if column.name == "shap_value" else column,
        ascending=[True, False],
    ).reset_index(drop=True)
