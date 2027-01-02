import pandas as pd
import pytest

from fraudlens.data.schema import resolve_target_column, validate_binary_dataset


def test_target_alias_is_case_insensitive():
    frame = pd.DataFrame({"AMOUNT": [1, 2], "Class": [0, 1]})
    assert resolve_target_column(frame) == "Class"


def test_schema_profile_counts_labels_and_features():
    frame = pd.DataFrame({"id": range(40), "Amount": [float(x) for x in range(40)], "Class": [0] * 30 + [1] * 10})
    clean, profile = validate_binary_dataset(frame)
    assert profile.rows == 40
    assert profile.fraud_count == 10
    assert profile.legitimate_count == 30
    assert profile.feature_columns == ("Amount",)
    assert "Class" in clean.columns


def test_schema_rejects_missing_and_non_numeric_features():
    too_few = pd.DataFrame({"x": [1, 2, 3, 4], "Class": [0, 0, 0, 1]})
    # The data validator requires at least 10 positive examples to avoid meaningless split estimates.
    with pytest.raises(ValueError, match="Only 1 fraud"):
        validate_binary_dataset(too_few)

    rows = 20
    frame = pd.DataFrame({"x": ["bad"] * rows, "Class": [0] * 19 + [1]})
    with pytest.raises(ValueError, match="numeric"):
        validate_binary_dataset(frame)


def test_schema_excludes_other_target_aliases_and_user_selected_columns():
    frame = pd.DataFrame(
        {
            "Amount": range(40),
            "fraud": [0] * 30 + [1] * 10,
            "post_review_code": [0] * 40,
            "Class": [0] * 30 + [1] * 10,
        }
    )
    _, profile = validate_binary_dataset(frame, target_column="Class", exclude_columns=["post_review_code"])
    assert profile.feature_columns == ("Amount",)


def test_schema_rejects_more_than_two_classes():
    frame = pd.DataFrame({"x": range(30), "Class": [0] * 10 + [1] * 10 + [2] * 10})
    with pytest.raises(ValueError, match="binary"):
        validate_binary_dataset(frame)


@pytest.mark.parametrize("sensitive_name", [
    "card_number",
    "primary_account_number",
    "CVV",
    "security-code",
    "pin",
    "track_2",
])
def test_schema_rejects_prohibited_payment_authentication_fields(sensitive_name):
    frame = pd.DataFrame({
        "Amount": range(40),
        sensitive_name: range(40),
        "Class": [0] * 30 + [1] * 10,
    })
    with pytest.raises(ValueError, match="prohibited payment/authentication"):
        validate_binary_dataset(frame)
