import numpy as np

from fraudlens.demo_data import generate_demo_transactions
from fraudlens.scoring import score_dataframe


class ProbabilityModel:
    def predict_proba(self, X):
        values = np.clip(X["Amount"].to_numpy() / 100, 0, 1)
        return np.column_stack([1 - values, values])


def test_demo_generator_is_labelled_and_binary():
    frame = generate_demo_transactions(rows=1200, fraud_rate=0.03)
    assert len(frame) == 1200
    assert set(frame["Class"].unique()) == {0, 1}
    assert "SYNTHETIC" not in frame.columns  # synthetic status is documented, not passed as model feature


def test_scoring_ranks_high_scores_first():
    bundle = {
        "format_version": 1,
        "champion": "baseline",
        "models": {"baseline": ProbabilityModel()},
        "feature_columns": ["Amount"],
        "target_column": "Class",
        "thresholds": {"baseline": 0.5},
        "validation_scores": {"baseline": np.array([0.1, 0.2, 0.3, 0.4, 0.6, 0.8])},
        "validation_quantiles": {"baseline": [0.3, 0.7, 0.8]},
    }
    result = score_dataframe(__import__("pandas").DataFrame({"Amount": [90, 10, 70]}), bundle)
    assert result["Amount"].tolist() == [90, 70, 10]
    assert result["rank"].tolist() == [1, 2, 3]
    assert "Class" not in result.columns



def test_scoring_applies_calibrator_and_preserves_raw_model_score():
    class LinearCalibrator:
        def predict_proba(self, values):
            probabilities = np.clip(values[:, 0], 0.0, 1.0)
            return np.column_stack([1.0 - probabilities, probabilities])

    bundle = {
        "format_version": 1,
        "champion": "baseline",
        "models": {"baseline": ProbabilityModel()},
        "calibrators": {"baseline": LinearCalibrator()},
        "feature_columns": ["Amount"],
        "target_column": "Class",
        "thresholds": {"baseline": 0.5},
        "validation_scores": {"baseline": np.array([0.1, 0.2, 0.3, 0.4, 0.6, 0.8])},
        "validation_quantiles": {"baseline": [0.3, 0.7, 0.8]},
    }
    result = score_dataframe(__import__("pandas").DataFrame({"Amount": [90, 10, 70]}), bundle)
    assert result["score_kind"].eq("calibrated_fraud_probability").all()
    assert np.allclose(result["fraud_probability"], result["model_score"])
    assert result["raw_model_score"].tolist() == [0.9, 0.7, 0.1]
