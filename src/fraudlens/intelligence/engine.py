"""Graph-aware financial transaction screening with evidence-linked findings."""
from __future__ import annotations

import hashlib
import math
from collections import defaultdict, deque
from datetime import timedelta

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler

from fraudlens.intelligence.schema import normalize_transactions


def _percentile(values: np.ndarray) -> np.ndarray:
    return pd.Series(values).rank(method="average", pct=True).to_numpy(dtype=float) * 100.0


def _features(frame: pd.DataFrame) -> tuple[pd.DataFrame, np.ndarray]:
    outgoing_count = frame.groupby("source_account").size().to_dict()
    outgoing_total = frame.groupby("source_account")["amount"].sum().to_dict()
    outgoing_degree = frame.groupby("source_account")["destination_account"].nunique().to_dict()
    incoming_count = frame.groupby("destination_account").size().to_dict()
    incoming_total = frame.groupby("destination_account")["amount"].sum().to_dict()
    incoming_degree = frame.groupby("destination_account")["source_account"].nunique().to_dict()
    rolling = np.zeros(len(frame), dtype=float)
    ordered = frame.copy()
    ordered["_original_index"] = np.arange(len(ordered))
    ordered = ordered.sort_values(["source_account", "event_time"], kind="mergesort")
    window = int(pd.Timedelta(hours=24).value)
    for _, group in ordered.groupby("source_account", sort=False):
        stamps = group["event_time"].astype("int64").to_numpy()
        left = np.searchsorted(stamps, stamps - window, side="right")
        rolling[group["_original_index"].to_numpy(dtype=int)] = np.arange(len(stamps)) - left + 1
    source_in = frame["source_account"].map(incoming_total).fillna(0).to_numpy(dtype=float)
    source_out = frame["source_account"].map(outgoing_total).fillna(0).to_numpy(dtype=float)
    hour = frame["event_time"].dt.hour.to_numpy(dtype=float)
    features = pd.DataFrame({
        "log_amount": np.log1p(frame["amount"].to_numpy(dtype=float)),
        "source_outgoing_count": frame["source_account"].map(outgoing_count).to_numpy(dtype=float),
        "source_unique_destinations": frame["source_account"].map(outgoing_degree).to_numpy(dtype=float),
        "source_incoming_count": frame["source_account"].map(incoming_count).fillna(0).to_numpy(dtype=float),
        "source_incoming_total_log": np.log1p(source_in),
        "source_outgoing_total_log": np.log1p(source_out),
        "source_out_in_ratio": source_out / np.maximum(source_in, 1.0),
        "destination_incoming_count": frame["destination_account"].map(incoming_count).to_numpy(dtype=float),
        "destination_unique_senders": frame["destination_account"].map(incoming_degree).to_numpy(dtype=float),
        "source_outgoing_24h_count": rolling,
        "hour_sin": np.sin(2.0 * math.pi * hour / 24.0),
        "hour_cos": np.cos(2.0 * math.pi * hour / 24.0),
    })
    return features, rolling


def _anomaly_ranks(features: pd.DataFrame, contamination: float, seed: int) -> tuple[np.ndarray, dict]:
    n = len(features)
    neutral = np.full(n, 50.0, dtype=float)
    if n < 25:
        return neutral, {
            "status": "insufficient_sample",
            "reason": "At least 25 transactions are required for exploratory anomaly ranking.",
            "calibrated_probability": False,
            "models": [],
        }
    matrix = StandardScaler().fit_transform(features.to_numpy(dtype=float))
    matrix = np.nan_to_num(matrix, nan=0.0, posinf=0.0, neginf=0.0)
    scores_by_model: dict[str, np.ndarray] = {}
    model_records = []
    unavailable_candidates = []

    isolation = IsolationForest(
        n_estimators=200, contamination=contamination, random_state=seed, n_jobs=-1
    ).fit(matrix)
    scores_by_model["isolation_forest"] = _percentile(-isolation.score_samples(matrix))
    model_records.append({
        "name": "isolation_forest",
        "family": "isolation_based",
        "status": "completed",
        "purpose": "Isolation-based outlier ranking.",
    })

    local = LocalOutlierFactor(
        n_neighbors=min(20, n - 1), contamination=contamination, novelty=False, n_jobs=-1
    )
    local.fit_predict(matrix)
    scores_by_model["local_outlier_factor"] = _percentile(-local.negative_outlier_factor_)
    model_records.append({
        "name": "local_outlier_factor",
        "family": "local_density",
        "status": "completed",
        "purpose": "Local-density outlier ranking.",
    })

    try:
        from pyod.models.ecod import ECOD
        from pyod.models.hbos import HBOS

        optional_models = [
            ("hbos", HBOS(contamination=contamination, n_bins=10), "Histogram-based outlier scoring."),
            ("ecod", ECOD(contamination=contamination), "Empirical cumulative-distribution outlier scoring."),
        ]
    except ImportError:
        optional_models = []
        unavailable_candidates = [
            {"name": name, "status": "skipped_optional_dependency", "optional_extra": "anomaly"}
            for name in ("hbos", "ecod")
        ]

    for name, estimator, purpose in optional_models:
        try:
            estimator.fit(matrix)
            raw_scores = np.asarray(estimator.decision_scores_, dtype=float)
            if raw_scores.shape != (n,) or not np.isfinite(raw_scores).all():
                raise ValueError("Detector returned invalid training scores.")
            scores_by_model[name] = _percentile(raw_scores)
            model_records.append({
                "name": name,
                "family": "density_or_distribution",
                "status": "completed",
                "purpose": purpose,
            })
        except (ValueError, FloatingPointError) as exc:
            unavailable_candidates.append({
                "name": name,
                "status": "failed",
                "reason": str(exc)[:240],
                "optional_extra": "anomaly",
            })

    ensemble = np.mean(np.vstack(list(scores_by_model.values())), axis=0)
    return ensemble, {
        "status": "exploratory",
        "method": "mean_of_individual_model_percentile_ranks",
        "calibrated_probability": False,
        "models": model_records,
        "unavailable_candidates": unavailable_candidates,
        "ensemble_members": list(scores_by_model),
        "warning": (
            "Unsupervised ranks are not fraud probabilities. Model availability and "
            "ensemble ranking do not establish predictive value; independent labelled "
            "validation and temporal stability testing are required before operational use."
        ),
    }


def _graph(frame: pd.DataFrame) -> tuple[list[dict], list[set[str]], list[dict]]:
    edges: dict[tuple[str, str], list[dict]] = defaultdict(list)
    adjacency: dict[str, list[str]] = defaultdict(list)
    undirected: dict[str, set[str]] = defaultdict(set)
    for row in frame.to_dict("records"):
        a, b = str(row["source_account"]), str(row["destination_account"])
        if a == b:
            continue
        if (a, b) not in edges:
            adjacency[a].append(b)
        edges[(a, b)].append(row)
        undirected[a].add(b)
        undirected[b].add(a)
    for a in adjacency:
        adjacency[a].sort()

    cycles: list[dict] = []
    seen: set[tuple[str, ...]] = set()
    for start in sorted(undirected):
        def walk(node: str, path: list[str], cycle_start: str = start) -> None:
            if len(cycles) >= 40:
                return
            for nxt in adjacency.get(node, []):
                if nxt == cycle_start and len(path) in (2, 3):
                    key = tuple(path)
                    if path[0] != min(path) or key in seen:
                        continue
                    rows = [edges[(path[i], path[(i + 1) % len(path)])][0] for i in range(len(path))]
                    times = [row["event_time"] for row in rows]
                    if times != sorted(times) or max(times) - min(times) > timedelta(days=7):
                        continue
                    seen.add(key)
                    cycles.append({
                        "accounts": path,
                        "transaction_refs": [str(row["transaction_id"]) for row in rows],
                        "edge_amounts": [float(row["amount"]) for row in rows],
                        "total_edge_amount": float(sum(row["amount"] for row in rows)),
                    })
                elif nxt not in path and len(path) < 3 and nxt >= cycle_start:
                    walk(nxt, [*path, nxt], cycle_start)
        walk(start, [start], start)

    components: list[set[str]] = []
    unseen = set(undirected)
    while unseen:
        start = unseen.pop()
        component = {start}
        queue = deque([start])
        while queue:
            node = queue.popleft()
            for neighbour in undirected[node]:
                if neighbour in unseen:
                    unseen.remove(neighbour)
                    component.add(neighbour)
                    queue.append(neighbour)
        components.append(component)

    summaries = []
    for (a, b, currency), rows in frame.groupby(
        ["source_account", "destination_account", "currency"], sort=False
    ):
        summaries.append({
            "source_account": str(a),
            "destination_account": str(b),
            "currency": str(currency),
            "transaction_count": int(len(rows)),
            "amount_total": float(rows["amount"].sum()),
            "transaction_refs": rows["transaction_id"].astype(str).head(5).tolist(),
        })
    summaries.sort(key=lambda item: (item["transaction_count"], item["amount_total"]), reverse=True)
    return cycles, components, summaries


def analyze_transactions(
    frame: pd.DataFrame,
    *,
    review_threshold: float | None = None,
    contamination: float = 0.02,
    random_state: int = 42,
    max_rows: int = 100_000,
) -> dict:
    """Create typology-oriented indicators; never infer criminality or illicit intent."""
    if not 0.001 <= contamination <= 0.5:
        raise ValueError("contamination must be between 0.001 and 0.5.")
    if review_threshold is not None and (
        not math.isfinite(float(review_threshold)) or float(review_threshold) <= 0
    ):
        raise ValueError("review_threshold must be a finite positive amount.")
    clean = normalize_transactions(frame, max_rows=max_rows)
    features, rolling = _features(clean)
    anomaly, model_info = _anomaly_ranks(features, float(contamination), int(random_state))
    findings: list[dict] = []

    def add(code: str, subject_type: str, subject_ref: str, description: str,
            refs: list[str], evidence: dict, weight: float, severity: str = "medium",
            category: str = "BEHAVIOURAL") -> None:
        refs = sorted(set(str(ref) for ref in refs))
        if not refs:
            return
        digest = hashlib.sha256((code + "|" + subject_ref + "|" + "|".join(refs)).encode()).hexdigest()[:12].upper()
        findings.append({
            "finding_id": f"F-{digest}", "code": code, "category": category,
            "severity": severity, "subject_type": subject_type, "subject_ref": subject_ref,
            "description": description, "transaction_refs": refs, "evidence": evidence,
            "_weight": float(weight),
        })

    incoming: dict[str, list[dict]] = defaultdict(list)
    outgoing: dict[str, list[dict]] = defaultdict(list)
    for row in clean.to_dict("records"):
        incoming[str(row["destination_account"])].append(row)
        outgoing[str(row["source_account"])].append(row)

    for account, in_rows in incoming.items():
        out_rows = outgoing.get(account, [])
        for entry in sorted(in_rows, key=lambda row: row["event_time"]):
            end = entry["event_time"] + timedelta(hours=24)
            subsequent = [row for row in out_rows if entry["event_time"] <= row["event_time"] <= end]
            counterparties = {row["destination_account"] for row in subsequent}
            amount_out = sum(float(row["amount"]) for row in subsequent)
            amount_in = float(entry["amount"])
            if len(subsequent) >= 2 and len(counterparties) >= 2 and amount_out >= amount_in * 0.8:
                add(
                    "RAPID_FUND_DISPERSAL", "ACCOUNT", account,
                    "An incoming transfer was followed within 24 hours by transfers to multiple counterparties; outgoing amount was at least 80% of the incoming amount.",
                    [entry["transaction_id"], *[row["transaction_id"] for row in subsequent]],
                    {"incoming_amount": amount_in, "outgoing_amount_in_window": amount_out,
                     "outgoing_counterparties": len(counterparties), "window_hours": 24,
                     "outflow_to_inflow_ratio": round(amount_out / amount_in, 4)},
                    1.7, "high",
                )
                break

    degree = clean.groupby("source_account")["destination_account"].nunique()
    if not degree.empty:
        cutoff = max(5, int(math.ceil(float(degree.quantile(0.95)))))
        for account, rows in clean.groupby("source_account", sort=False):
            unique = int(rows["destination_account"].nunique())
            if unique >= cutoff:
                add(
                    "HIGH_COUNTERPARTY_FAN_OUT", "ACCOUNT", str(account),
                    "The account transacted with an unusually large number of distinct destinations relative to this investigation sample.",
                    rows["transaction_id"].astype(str).tolist(),
                    {"unique_destinations": unique, "sample_95th_percentile": cutoff, "transaction_count": len(rows)},
                    0.9,
                )

    if len(rolling) >= 25:
        velocity_cutoff = max(5, int(math.ceil(float(np.quantile(rolling, 0.99)))))
        for account, rows in clean.groupby("source_account", sort=False):
            idx = rows.index.to_numpy(dtype=int)
            hot = idx[rolling[idx] >= velocity_cutoff]
            if len(hot):
                add(
                    "UNUSUAL_TRANSACTION_VELOCITY", "ACCOUNT", str(account),
                    "The account's outgoing transfer count in a rolling 24-hour window is at the extreme end of this sample.",
                    clean.loc[hot, "transaction_id"].astype(str).tolist(),
                    {"rolling_24h_count_cutoff": velocity_cutoff}, 0.8,
                )

    if review_threshold is not None:
        daily = clean.assign(_day=clean["event_time"].dt.floor("D"))
        for (account, day, currency), rows in daily.groupby(["source_account", "_day", "currency"], dropna=False):
            near = rows[(rows["amount"] < review_threshold) & (rows["amount"] >= review_threshold * 0.70)]
            total = float(near["amount"].sum())
            if len(near) >= 3 and total >= review_threshold:
                add(
                    "POSSIBLE_THRESHOLD_PROXIMITY_PATTERN", "ACCOUNT", str(account),
                    "Multiple same-day transfers fall within the configured review-amount band and sum to at least that value. This is not proof of intent or statutory structuring.",
                    near["transaction_id"].astype(str).tolist(),
                    {"configured_review_amount": float(review_threshold), "band_lower_bound": float(review_threshold * 0.70),
                     "observed_combined_amount": total, "currency": str(currency),
                     "event_date": day.isoformat(), "transaction_count": int(len(near))},
                    1.3, "high",
                )

    cycles, components, edge_summaries = _graph(clean)
    for cycle in cycles:
        accounts = cycle["accounts"]
        add(
            "SHORT_CIRCULAR_FUND_FLOW", "ACCOUNT_NETWORK", " -> ".join(accounts + [accounts[0]]),
            "A directed two- or three-edge transfer cycle appears in chronological order within seven days. Legitimate explanations are possible and require corroboration.",
            cycle["transaction_refs"], cycle, 1.2, "high",
        )

    entity_accounts: dict[str, set[str]] = defaultdict(set)
    entity_refs: dict[str, list[str]] = defaultdict(list)
    for row in clean.to_dict("records"):
        for account_col, entity_col in (("source_account", "source_entity_id"), ("destination_account", "destination_entity_id")):
            entity = row.get(entity_col)
            if pd.notna(entity):
                entity_accounts[str(entity)].add(str(row[account_col]))
                entity_refs[str(entity)].append(str(row["transaction_id"]))
    for entity, accounts in entity_accounts.items():
        if len(accounts) >= 2:
            add(
                "SHARED_ENTITY_ACCOUNT_LINK", "ENTITY", entity,
                "The supplied records associate multiple account references with the same declared entity reference. Verify source quality and ownership semantics.",
                entity_refs[entity], {"linked_account_count": len(accounts), "account_refs": sorted(accounts)},
                0.8, category="NETWORK",
            )

    cross = clean[
        clean["source_country"].notna()
        & clean["destination_country"].notna()
        & clean["source_country"].ne(clean["destination_country"])
    ]
    for row in cross.head(100).to_dict("records"):
        add(
            "CROSS_BORDER_MOVEMENT_CONTEXT", "TRANSACTION", str(row["transaction_id"]),
            "Source and destination country fields differ. Cross-border movement is not inherently suspicious and is shown as context only.",
            [row["transaction_id"]],
            {"source_country": str(row["source_country"]), "destination_country": str(row["destination_country"]),
             "amount": float(row["amount"]), "currency": str(row["currency"])},
            0.0, "info", "CONTEXT",
        )

    if model_info["status"] == "exploratory":
        for idx in np.flatnonzero(anomaly >= 97.5):
            row = clean.iloc[int(idx)]
            add(
                "UNSUPERVISED_TRANSACTION_ANOMALY", "TRANSACTION", str(row["transaction_id"]),
                "Independent unsupervised models rank this transaction among the most unusual observations in this supplied sample.",
                [row["transaction_id"]],
                {"combined_anomaly_percentile": round(float(anomaly[idx]), 2),
                 "models": ["isolation_forest", "local_outlier_factor"]},
                1.0, category="MODEL",
            )

    refs_by_transaction: dict[str, list[str]] = defaultdict(list)
    weights: dict[str, float] = defaultdict(float)
    for finding in findings:
        for ref in finding["transaction_refs"]:
            refs_by_transaction[ref].append(finding["code"])
            weights[ref] += finding["_weight"]

    transactions = []
    for idx, row in clean.iterrows():
        ref = str(row["transaction_id"])
        rule = min(100.0, weights[ref] * 35.0)
        priority = 0.65 * float(anomaly[idx]) + 0.35 * rule
        band = "HIGH" if priority >= 75 else "MEDIUM" if priority >= 50 else "LOW"
        transactions.append({
            "transaction_id": ref, "event_time": row["event_time"].isoformat(),
            "source_account": str(row["source_account"]), "destination_account": str(row["destination_account"]),
            "amount": float(row["amount"]), "currency": str(row["currency"]),
            "anomaly_percentile": round(float(anomaly[idx]), 2),
            "priority_score": round(float(priority), 2), "priority_band": band,
            "finding_codes": sorted(set(refs_by_transaction[ref])),
        })
    scores = {row["transaction_id"]: row["priority_score"] for row in transactions}
    for finding in findings:
        score = max((scores.get(ref, 0.0) for ref in finding["transaction_refs"]), default=0.0)
        finding["priority_score"] = round(score, 2)
        finding["priority_band"] = "HIGH" if score >= 75 else "MEDIUM" if score >= 50 else "LOW"
        finding.pop("_weight", None)
    transactions.sort(key=lambda row: (row["priority_score"], row["anomaly_percentile"]), reverse=True)
    findings.sort(key=lambda row: (row["priority_score"], row["severity"] == "high"), reverse=True)
    totals = clean.groupby("currency")["amount"].sum().sort_index().to_dict()
    digest = hashlib.sha256(clean.to_csv(index=False, date_format="%Y-%m-%dT%H:%M:%S%z").encode()).hexdigest()
    accounts = set(clean["source_account"]) | set(clean["destination_account"])
    return {
        "report_version": "1.0",
        "dataset_fingerprint_sha256": digest,
        "generated_at": pd.Timestamp.now(tz="UTC").isoformat(),
        "overview": {
            "transaction_count": int(len(clean)), "account_count": len(accounts),
            "linked_entity_count": len(entity_accounts),
            "unique_directed_account_pairs": len(edge_summaries),
            "connected_components": len(components),
            "largest_component_accounts": max((len(c) for c in components), default=0),
            "cross_border_transaction_count": len(cross),
            "finding_count": len(findings),
            "high_priority_transaction_count": sum(row["priority_band"] == "HIGH" for row in transactions),
            "amount_totals_by_currency": {str(k): float(v) for k, v in totals.items()},
            "configured_review_threshold": float(review_threshold) if review_threshold is not None else None,
        },
        "model_evidence": model_info,
        "network": {
            "account_nodes": len(accounts), "linked_entity_nodes": len(entity_accounts),
            "directed_account_pairs": len(edge_summaries), "connected_components": len(components),
            "largest_component_accounts": max((len(c) for c in components), default=0),
            "short_cycles_detected": len(cycles), "top_edges": edge_summaries[:100], "cycles": cycles,
        },
        "findings": findings[:250], "prioritized_transactions": transactions[:500],
        "limitations": [
            "Anomaly percentiles and priority scores are not calibrated fraud probabilities.",
            "Patterns are indicators for review, not determinations of criminality or illicit intent.",
            "Cross-border activity is contextual and does not increase priority by itself.",
            "A configured review amount is organisation-defined and is not a statutory reporting threshold.",
            "The graph covers only relationships present in the supplied transaction file.",
            "Models are exploratory and are not validated against an independent labelled population.",
            "No account restriction, payment decline, sanctions decision or law-enforcement action is performed.",
        ],
    }
