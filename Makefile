.PHONY: install test lint demo train serve simulate

install:
	python -m pip install -e ".[all]"

test:
	pytest

lint:
	ruff check src tests

demo:
	fraudlens demo-data --output data/raw/demo_transactions.csv
	fraudlens train --data data/raw/demo_transactions.csv

serve:
	fraudlens serve

simulate:
	fraudlens simulate --count 100 --interval 0.5 --anomaly-rate 0.08
