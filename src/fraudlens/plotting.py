"""Publication-friendly evaluation plots from a saved test bundle."""

from __future__ import annotations

from pathlib import Path

import numpy as np
from sklearn.metrics import confusion_matrix, precision_recall_curve

from fraudlens.scoring import load_bundle


def create_evaluation_plots(bundle_path: str | Path, output_dir: str | Path) -> list[Path]:
    try:
        import matplotlib.pyplot as plt
    except ImportError as exc:
        raise RuntimeError("Plotting is optional. Install it with `pip install -e '.[plots]'`.") from exc

    bundle = load_bundle(bundle_path)
    y_true = np.asarray(bundle["test_labels"], dtype=int)
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    generated: list[Path] = []

    fig, axis = plt.subplots(figsize=(8.5, 6.2))
    for name, scores in bundle["test_scores"].items():
        precision, recall, _ = precision_recall_curve(y_true, np.asarray(scores, dtype=float))
        ap = bundle["test_metrics"][name]["average_precision"]
        axis.plot(recall, precision, label=f"{name} (AP={ap:.4f})")
    axis.axhline(float(np.mean(y_true)), linestyle="--", linewidth=1, label="Fraud prevalence")
    axis.set(xlabel="Recall", ylabel="Precision", title="Precision–Recall curves (held-out test set)")
    axis.set_xlim(0, 1)
    axis.set_ylim(0, 1.02)
    axis.grid(alpha=0.2)
    axis.legend(loc="best", fontsize=8)
    fig.tight_layout()
    pr_path = output / "precision_recall_curves.png"
    fig.savefig(pr_path, dpi=180)
    plt.close(fig)
    generated.append(pr_path)

    champion = bundle["champion"]
    threshold = float(bundle["thresholds"][champion])
    predictions = (np.asarray(bundle["test_scores"][champion]) >= threshold).astype(int)
    matrix = confusion_matrix(y_true, predictions, labels=[0, 1])
    fig, axis = plt.subplots(figsize=(5.8, 4.8))
    image = axis.imshow(matrix, interpolation="nearest")
    axis.figure.colorbar(image, ax=axis, fraction=0.046, pad=0.04)
    axis.set(
        xticks=[0, 1],
        yticks=[0, 1],
        xticklabels=["Legitimate", "Fraud"],
        yticklabels=["Legitimate", "Fraud"],
        xlabel="Predicted label",
        ylabel="True label",
        title=f"Champion confusion matrix: {champion}",
    )
    for (row, column), value in np.ndenumerate(matrix):
        axis.text(column, row, f"{value:,}", ha="center", va="center")
    fig.tight_layout()
    cm_path = output / "champion_confusion_matrix.png"
    fig.savefig(cm_path, dpi=180)
    plt.close(fig)
    generated.append(cm_path)
    return generated
