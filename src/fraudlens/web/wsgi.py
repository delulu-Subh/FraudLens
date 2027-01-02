"""Gunicorn WSGI entry point. Production settings are validated by create_app."""

from fraudlens.web.app import create_app
from fraudlens.web.lifecycle import register_feature_provider_shutdown

app = create_app()
register_feature_provider_shutdown(app.extensions.get("fraudlens_feature_provider"))
