from configparser import ConfigParser
from pathlib import Path

import pytest

SYSTEMD_DIR = Path(__file__).parents[1] / "deploy" / "systemd"


def read_unit(name: str) -> ConfigParser:
    parser = ConfigParser(interpolation=None, strict=True)
    path = SYSTEMD_DIR / name
    assert path.is_file(), f"Missing deployment unit: {path}"
    with path.open(encoding="utf-8") as stream:
        parser.read_file(stream)
    return parser


@pytest.mark.parametrize(
    ("service_name", "timer_name", "expected_command"),
    [
        (
            "fraudlens-monitoring-evaluate.service",
            "fraudlens-monitoring-evaluate.timer",
            "/opt/fraudlens/.venv/bin/fraudlens monitor-label-drift --all-active-tenants",
        ),
        (
            "fraudlens-monitoring-dispatch.service",
            "fraudlens-monitoring-dispatch.timer",
            "/opt/fraudlens/.venv/bin/fraudlens dispatch-monitoring-notifications --all-active-tenants",
        ),
    ],
)
def test_monitoring_scheduler_service_uses_restricted_runtime_identity(
    service_name: str,
    timer_name: str,
    expected_command: str,
):
    service = read_unit(service_name)
    config = service["Service"]

    assert config["Type"] == "oneshot"
    assert config["User"] == "fraudlens"
    assert config["Group"] == "fraudlens"
    assert config["WorkingDirectory"] == "/opt/fraudlens"
    assert config["EnvironmentFile"] == "/etc/fraudlens/monitoring.env"
    assert config["UMask"] == "0077"
    assert config["NoNewPrivileges"].lower() == "true"
    assert config["ProtectSystem"] == "strict"
    assert config["ProtectHome"].lower() == "true"
    assert config["PrivateTmp"].lower() == "true"
    assert config["ExecStart"].startswith(expected_command)
    assert "FRAUDLENS_MIGRATION_DATABASE_URL" not in config["ExecStart"]
    assert "MIGRATION_DATABASE_URL" not in config["EnvironmentFile"]


def test_monitoring_scheduler_timers_are_persistent_and_have_expected_cadence():
    evaluation = read_unit("fraudlens-monitoring-evaluate.timer")["Timer"]
    dispatch = read_unit("fraudlens-monitoring-dispatch.timer")["Timer"]

    assert evaluation["OnCalendar"] == "*-*-* 02:15:00"
    assert evaluation["Persistent"].lower() == "true"
    assert evaluation["Unit"] == "fraudlens-monitoring-evaluate.service"

    assert dispatch["OnCalendar"] == "*:0/5"
    assert dispatch["Persistent"].lower() == "true"
    assert dispatch["Unit"] == "fraudlens-monitoring-dispatch.service"


def test_monitoring_scheduler_templates_do_not_embed_secrets_or_migration_urls():
    for path in SYSTEMD_DIR.glob("fraudlens-monitoring-*"):
        source = path.read_text(encoding="utf-8")
        lowered = source.lower()
        assert "password=" not in lowered
        assert "secret=" not in lowered
        assert "postgresql://" not in lowered
        assert "FRAUDLENS_MIGRATION_DATABASE_URL" not in source
