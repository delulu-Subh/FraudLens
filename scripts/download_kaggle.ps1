$ErrorActionPreference = "Stop"

if (-not (Get-Command kaggle -ErrorAction SilentlyContinue)) {
    throw "Kaggle CLI is not installed. Install it with: python -m pip install kaggle"
}

New-Item -ItemType Directory -Force -Path "data/raw" | Out-Null
kaggle datasets download -d mlg-ulb/creditcardfraud -p data/raw --unzip

if (-not (Test-Path "data/raw/creditcard.csv")) {
    throw "The download completed but data/raw/creditcard.csv was not found. Inspect the extracted files."
}

Write-Host "Dataset ready at data/raw/creditcard.csv"
