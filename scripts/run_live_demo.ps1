param(
    [int]$Rows = 12000,
    [int]$Events = 120,
    [double]$Interval = 0.5,
    [double]$AnomalyRate = 0.08
)

$ErrorActionPreference = "Stop"

Write-Host "[1/3] Generating synthetic demo transactions..."
fraudlens demo-data --output data/raw/demo_transactions.csv --rows $Rows --fraud-rate 0.015

Write-Host "[2/3] Training the model bundle..."
fraudlens train --data data/raw/demo_transactions.csv --target-column Class --output artifacts/model_bundle.joblib

Write-Host "[3/3] Model ready. Start the dashboard in this terminal:"
Write-Host "  fraudlens serve --host 127.0.0.1 --port 5000"
Write-Host "Then open a second PowerShell terminal and run:"
Write-Host "  fraudlens simulate --count $Events --interval $Interval --anomaly-rate $AnomalyRate"
