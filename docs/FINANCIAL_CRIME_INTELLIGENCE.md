# Financial Crime Intelligence — first implementation slice

## Product direction

FraudLens is expanding from single-transaction fraud scoring into a multi-typology financial-crime intelligence and investigation workspace. This first slice analyses an authorised transaction ledger, builds an account-transfer graph, derives behavioural features, runs complementary unsupervised models and returns evidence-linked indicators for human review.

This is an analyst decision-support prototype. It does not determine that a person or organisation is criminal, establish illicit intent, or trigger payment blocks, account restrictions, sanctions decisions or law-enforcement action.

## Investigator workflow

1. A signed-in investigator opens **Financial crime intelligence**.
2. The investigator downloads the synthetic demonstration ledger or supplies an authorised CSV.
3. FraudLens validates the schema, timezone semantics, row/column limits and prohibited sensitive fields.
4. The analysis builds directed account relationships and behavioural features.
5. Isolation Forest and Local Outlier Factor generate independent anomaly rankings. Their percentile ranks are combined; they are not probabilities.
6. Typology-oriented checks identify rapid dispersal, high counterparty fan-out, unusual velocity, optional threshold-proximity patterns, short directed cycles and shared declared entity references.
7. The investigator receives a prioritised transaction queue and findings linked to source transaction IDs, with evidence values and limitations.

CSV import is enabled only in development/testing. Production uploads remain disabled. Production requires an approved institutional ingestion path with authenticated source, provenance verification, tenant scoping and retention controls.

## Canonical input contract

Required CSV columns:

| Column | Meaning |
|---|---|
| `transaction_id` | Unique source transaction reference within the dataset |
| `event_time` | ISO-8601 timestamp including a timezone offset |
| `source_account` | Pseudonymous source-account reference |
| `destination_account` | Pseudonymous destination-account reference |
| `amount` | Finite positive numeric transaction amount |

Optional columns: `currency`, `source_country`, `destination_country`, `source_entity_id`, `destination_entity_id`.

Country values should use ISO 3166-1 alpha-2 codes. Both country fields must be supplied together. This analysis does not perform currency conversion; totals are grouped by currency and must not be compared across currencies.

Do not upload PAN, card numbers, CVV, CVC, PIN, track data, passwords, secrets or unnecessary personal identifiers. Use pseudonymous account/entity references. A transaction-only file cannot establish beneficial ownership, the legitimacy of trade activity or a person's involvement in crime.

## Models and detection methods

| Method | Output | Caveat |
|---|---|---|
| Isolation Forest | Unsupervised transaction outlier percentile | Not a fraud probability |
| Local Outlier Factor | Local-density outlier percentile | Sensitive to neighbourhood composition and sample quality |
| Rapid fund dispersal | Incoming transfer followed within 24 hours by multiple outflows totalling at least 80% of that inflow | Not proof of layering or illicit intent |
| High counterparty fan-out | Distinct destination count unusual relative to the sample | May be normal for merchants and aggregators |
| Unusual transaction velocity | High outgoing count in a rolling 24-hour window | Must be calibrated to legitimate account profiles |
| Threshold-proximity pattern | Repeated same-day, same-account, same-currency values in 70–100% of an explicitly configured review amount | Disabled by default; organisation-defined, not a statutory threshold |
| Short circular fund flow | Chronological two- or three-edge directed cycle within seven days | Refund, treasury and settlement flows can form cycles |
| Shared entity-account link | Multiple accounts tied to one declared entity reference | Source mapping needs independent verification |
| Cross-border context | Different source/destination country codes | Cross-border activity is not used as an anomaly feature, is not inherently suspicious and does not add rule priority |

The combined queue score is a heuristic combining anomaly percentile and weighted rule indicators. It is not calibrated and must not be described as a probability of fraud, money laundering or criminality.

## Run locally

Generate deterministic synthetic data:

```powershell
fraudlens intelligence-demo-data --output data/raw/financial_flows_demo.csv --rows 1200 --random-seed 42
```

Run the analysis and write a JSON report:

```powershell
fraudlens investigate --data data/raw/financial_flows_demo.csv --output reports/financial_crime_intelligence.json
```

Optionally configure an organisation-specific review value (not a statutory threshold):

```powershell
fraudlens investigate --data data/raw/financial_flows_demo.csv --review-threshold 25000 --output reports/financial_crime_intelligence.json
```

Start the authenticated web application:

```powershell
fraudlens serve --host 127.0.0.1 --port 5000
```

Open `http://127.0.0.1:5000/intelligence` and sign in using an authorised analyst account.

## Known limitations and engineering gates

- This slice is stateless: uploaded ledgers and reports are analysed in memory and are not persisted as investigation cases.
- The graph contains only relationships in the supplied file. No bank, company, beneficial ownership, device, trade, customs, sanctions or intelligence connectors exist in this slice.
- Shared entity identifiers are declarations in the input, not verified identity resolution.
- Cycle search is bounded to two- and three-edge cycles within seven days.
- Models are exploratory; no independent labelled evaluation, time holdout, calibrated operating policy or adjudicated feedback exists for these typologies.
- Graph neural networks and temporal sequence models are deferred until representative, multi-entity event data and rigorous evaluation protocols exist.
- Institutional ingestion requires an approved partner contract, authentication, signed provenance, tenant-safe persistence, retention rules and operational review.
- Findings require corroboration, alternative-explanation review and an authorised human decision.
