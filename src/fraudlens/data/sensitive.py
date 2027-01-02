"""Data-field denylist for prohibited payment credentials and direct identifiers."""

from __future__ import annotations

import re
from collections.abc import Iterable

PROHIBITED_FIELD_NAMES = frozenset({
    "pan",
    "primaryaccountnumber",
    "fullpan",
    "cardnumber",
    "creditcardnumber",
    "debitcardnumber",
    "cvv",
    "cvv2",
    "cvc",
    "cvc2",
    "cardverificationvalue",
    "cardverificationcode",
    "pin",
    "pincode",
    "track1",
    "track2",
    "trackdata",
    "magneticstripe",
    "magstripe",
    "securitycode",
    "cardsecuritycode",
    "password",
    "passwd",
    "secret",
    "authenticationsecret",
    "authdata",
    "ssn",
    "socialsecuritynumber",
})


def prohibited_sensitive_columns(columns: Iterable[object]) -> list[str]:
    """Return columns that appear to contain prohibited payment/authentication data."""
    rejected: list[str] = []
    for column in columns:
        original = str(column)
        normalized = re.sub(r"[^a-z0-9]", "", original.casefold())
        if normalized in PROHIBITED_FIELD_NAMES:
            rejected.append(original)
    return rejected


def reject_prohibited_sensitive_columns(columns: Iterable[object]) -> None:
    """Reject prohibited names instead of silently training on or persisting them."""
    rejected = prohibited_sensitive_columns(columns)
    if rejected:
        raise ValueError(
            "Input contains prohibited payment/authentication fields. Remove them before use: "
            + ", ".join(sorted(rejected))
        )
