from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor

from fraudlens.web.lifecycle import register_feature_provider_shutdown


def test_provider_shutdown_hook_is_registered_and_idempotent():
    callbacks = []
    calls = []

    class Provider:
        def close(self):
            calls.append("closed")

    shutdown = register_feature_provider_shutdown(
        Provider(),
        register=callbacks.append,
    )

    assert shutdown is not None
    assert callbacks == [shutdown]
    shutdown()
    shutdown()

    assert calls == ["closed"]


def test_provider_shutdown_hook_is_thread_safe():
    calls = []

    class Provider:
        def close(self):
            calls.append("closed")

    shutdown = register_feature_provider_shutdown(
        Provider(),
        register=lambda _callback: None,
    )
    assert shutdown is not None

    with ThreadPoolExecutor(max_workers=8) as executor:
        list(executor.map(lambda _index: shutdown(), range(32)))

    assert calls == ["closed"]


def test_provider_without_close_is_not_registered():
    callbacks = []

    assert register_feature_provider_shutdown(
        object(),
        register=callbacks.append,
    ) is None
    assert callbacks == []


def test_provider_shutdown_failure_logs_only_exception_type(caplog):
    class Provider:
        def close(self):
            raise RuntimeError("secret endpoint token must not be logged")

    shutdown = register_feature_provider_shutdown(
        Provider(),
        register=lambda _callback: None,
    )
    assert shutdown is not None

    with caplog.at_level(logging.WARNING, logger="fraudlens.web.lifecycle"):
        shutdown()

    assert "RuntimeError" in caplog.text
    assert "secret endpoint token" not in caplog.text
