"""Process-level cleanup for trusted feature-provider resources."""

from __future__ import annotations

import atexit
import logging
import threading
from collections.abc import Callable

_LOGGER = logging.getLogger(__name__)


def register_feature_provider_shutdown(
    provider,
    *,
    register: Callable[[Callable[[], None]], object] | None = None,
) -> Callable[[], None] | None:
    """Register an idempotent process-exit hook for providers exposing close()."""
    close = getattr(provider, "close", None)
    if not callable(close):
        return None

    registrar = register or atexit.register
    lock = threading.Lock()
    state = {"closed": False}

    def shutdown() -> None:
        with lock:
            if state["closed"]:
                return
            state["closed"] = True
        try:
            close()
        except Exception as exc:
            # Do not emit exception text: adapters may include endpoint or credential data.
            _LOGGER.warning(
                "Feature provider shutdown failed (%s).",
                type(exc).__name__,
            )

    registrar(shutdown)
    return shutdown
