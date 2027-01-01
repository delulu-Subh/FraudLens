"""Gunicorn WSGI entry point. Production settings are validated by create_app."""

from fraudlens.web.app import create_app

app = create_app()
