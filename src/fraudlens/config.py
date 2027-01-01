"""Project configuration and filesystem conventions."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Settings:
    data_dir: Path = PROJECT_ROOT / "data"
    artifact_dir: Path = PROJECT_ROOT / "artifacts"
    report_dir: Path = PROJECT_ROOT / "reports"
    model_bundle: Path = PROJECT_ROOT / "artifacts" / "model_bundle.joblib"
    database_url: str = f"sqlite:///{(PROJECT_ROOT / 'instance' / 'fraudlens.db').as_posix()}"
    secret_key: str = "development-only-change-me"
    max_upload_mb: int = 25

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv(PROJECT_ROOT / ".env", override=False)
        return cls(
            model_bundle=Path(os.getenv("FRAUDLENS_MODEL_BUNDLE", str(PROJECT_ROOT / "artifacts" / "model_bundle.joblib"))),
            database_url=os.getenv(
                "FRAUDLENS_DATABASE_URL",
                f"sqlite:///{(PROJECT_ROOT / 'instance' / 'fraudlens.db').as_posix()}",
            ),
            secret_key=os.getenv("FRAUDLENS_SECRET_KEY", "development-only-change-me"),
            max_upload_mb=int(os.getenv("FRAUDLENS_MAX_UPLOAD_MB", "25")),
        )


def ensure_project_dirs(settings: Settings | None = None) -> None:
    cfg = settings or Settings.from_env()
    for path in (cfg.data_dir / "raw", cfg.data_dir / "processed", cfg.artifact_dir, cfg.report_dir):
        path.mkdir(parents=True, exist_ok=True)
    (PROJECT_ROOT / "instance").mkdir(parents=True, exist_ok=True)
