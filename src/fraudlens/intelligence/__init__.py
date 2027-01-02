"""Financial-crime intelligence analysis primitives.

The package produces evidence-linked investigative indicators. It does not
classify a person or entity as criminal and does not make payment decisions.
"""
from fraudlens.intelligence.engine import analyze_transactions
from fraudlens.intelligence.schema import REQUIRED_COLUMNS, normalize_transactions

__all__ = ["REQUIRED_COLUMNS", "analyze_transactions", "normalize_transactions"]
