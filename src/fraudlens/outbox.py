"""Transactional outbox dispatcher backed by Redis Streams.

Delivery semantics are at-least-once. A crash after XADD and before the
published-state commit can re-publish the same stable event_id; consumers must
deduplicate by event_id before applying side effects.
"""
from __future__ import annotations

import json
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, or_, select, update

from fraudlens.storage import OutboxEvent, Tenant, tenant_session


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _retry_delay(attempts: int, base_seconds: float, maximum_seconds: float) -> float:
    return min(maximum_seconds, base_seconds * (2 ** max(0, attempts - 1)))


def dispatch_once(
    session_factory,
    redis_client,
    *,
    tenant_id: int,
    batch_size: int = 100,
    max_attempts: int = 8,
    lease_seconds: int = 60,
    base_backoff_seconds: float = 1.0,
    max_backoff_seconds: float = 300.0,
    stream_name: str = "fraudlens:events",
    dead_letter_stream: str = "fraudlens:events:dead",
    stream_maxlen: int = 100_000,
) -> dict[str, int]:
    """Claim, publish and update one bounded batch of pending outbox events."""
    if batch_size < 1 or max_attempts < 1 or lease_seconds < 1:
        raise ValueError("batch_size, max_attempts and lease_seconds must be positive.")
    if base_backoff_seconds <= 0 or max_backoff_seconds < base_backoff_seconds:
        raise ValueError("Retry backoff limits are invalid.")

    if not isinstance(tenant_id, int) or tenant_id < 1:
        raise ValueError("A positive tenant_id is required for outbox dispatch.")
    now = datetime.now(UTC)
    lease_deadline = now + timedelta(seconds=lease_seconds)
    claimed: list[dict[str, Any]] = []

    with tenant_session(session_factory, tenant_id) as session:
        dialect = session.bind.dialect.name if session.bind is not None else ""
        eligible = and_(
            OutboxEvent.available_at <= now,
            or_(
                OutboxEvent.status == "pending",
                and_(
                    OutboxEvent.status == "processing",
                    OutboxEvent.lease_until.is_not(None),
                    OutboxEvent.lease_until <= now,
                ),
            ),
        )
        statement = (
            select(OutboxEvent)
            .where(eligible, OutboxEvent.tenant_id == tenant_id)
            .order_by(OutboxEvent.created_at.asc(), OutboxEvent.id.asc())
            .limit(batch_size)
            .with_for_update(skip_locked=dialect == "postgresql")
        )
        rows = session.scalars(statement).all()
        for row in rows:
            lease_token = str(uuid.uuid4())
            row.status = "processing"
            row.attempts += 1
            row.lease_until = lease_deadline
            row.lease_token = lease_token
            claimed.append(
                {
                    "id": row.id,
                    "tenant_id": row.tenant_id,
                    "event_type": row.event_type,
                    "payload": row.payload,
                    "created_at": _as_utc(row.created_at),
                    "lease_token": lease_token,
                    "attempts": row.attempts,
                }
            )
        session.commit()

    counters = {
        "claimed": len(claimed),
        "published": 0,
        "retried": 0,
        "dead_lettered": 0,
        "errors": 0,
    }

    for item in claimed:
        fields = {
            "event_id": item["id"],
            "tenant_id": str(item["tenant_id"]),
            "event_type": item["event_type"],
            "payload": json.dumps(item["payload"], sort_keys=True, separators=(",", ":")),
            "created_at": item["created_at"].isoformat() if item["created_at"] else now.isoformat(),
        }
        try:
            redis_client.xadd(stream_name, fields, maxlen=stream_maxlen, approximate=True)
        except Exception as exc:
            counters["errors"] += 1
            _record_failure(
                session_factory,
                redis_client,
                item,
                exc,
                tenant_id=tenant_id,
                now=datetime.now(UTC),
                max_attempts=max_attempts,
                base_backoff_seconds=base_backoff_seconds,
                max_backoff_seconds=max_backoff_seconds,
                dead_letter_stream=dead_letter_stream,
                stream_maxlen=stream_maxlen,
            )
            with tenant_session(session_factory, tenant_id) as session:
                current = session.get(OutboxEvent, item["id"])
                if current is not None and current.lease_token != item["lease_token"]:
                    continue
                current_state = current.status if current is not None else None
            if current_state == "dead":
                counters["dead_lettered"] += 1
            elif current_state == "pending":
                counters["retried"] += 1
            continue

        with tenant_session(session_factory, tenant_id) as session:
            result = session.execute(
                update(OutboxEvent)
                .where(
                    OutboxEvent.id == item["id"],
                    OutboxEvent.status == "processing",
                    OutboxEvent.lease_token == item["lease_token"],
                )
                .values(
                    status="published",
                    published_at=datetime.now(UTC),
                    lease_until=None,
                    lease_token=None,
                    last_error=None,
                )
            )
            session.commit()
            if result.rowcount == 1:
                counters["published"] += 1
            else:
                # The event may already have been reclaimed after a lease expiry.
                # Its stable event_id makes any duplicate broker record detectable.
                counters["errors"] += 1

    return counters


def _record_failure(
    session_factory,
    redis_client,
    item: dict[str, Any],
    error: Exception,
    *,
    tenant_id: int,
    now: datetime,
    max_attempts: int,
    base_backoff_seconds: float,
    max_backoff_seconds: float,
    dead_letter_stream: str,
    stream_maxlen: int,
) -> None:
    # Never persist arbitrary connector exception text; it can contain endpoints or credentials.\n    message = type(error).__name__[:1000]
    should_dead_letter = item["attempts"] >= max_attempts
    dead_letter_published = False

    if should_dead_letter:
        try:
            redis_client.xadd(
                dead_letter_stream,
                {
                    "event_id": item["id"],
                    "tenant_id": str(item["tenant_id"]),
                    "event_type": item["event_type"],
                    "payload": json.dumps(item["payload"], sort_keys=True, separators=(",", ":")),
                    "attempts": str(item["attempts"]),
                    "last_error": message,
                    "failed_at": now.isoformat(),
                },
                maxlen=stream_maxlen,
                approximate=True,
            )
            dead_letter_published = True
        except Exception:
            # Keep it retryable; never mark a row dead if the DLQ write failed.
            dead_letter_published = False

    with tenant_session(session_factory, tenant_id) as session:
        result = session.execute(
            update(OutboxEvent)
            .where(
                OutboxEvent.id == item["id"],
                OutboxEvent.status == "processing",
                OutboxEvent.lease_token == item["lease_token"],
            )
            .values(
                status="dead" if dead_letter_published else "pending",
                available_at=(
                    now + timedelta(
                        seconds=_retry_delay(
                            item["attempts"], base_backoff_seconds, max_backoff_seconds
                        )
                    )
                ),
                lease_until=None,
                lease_token=None,
                last_error=message,
            )
        )
        session.commit()
        if result.rowcount != 1:
            # Another worker owns a newer lease. Its delivery result takes precedence.
            return


def run_worker(
    session_factory,
    redis_client,
    *,
    poll_interval_seconds: float = 1.0,
    batch_size: int = 100,
    max_attempts: int = 8,
    once: bool = False,
) -> None:
    """Run the outbox dispatcher until interrupted or one batch is processed."""
    if poll_interval_seconds <= 0:
        raise ValueError("poll_interval_seconds must be positive.")
    while True:
        with session_factory() as session:
            tenant_ids = session.scalars(
                select(Tenant.id).where(Tenant.active.is_(True)).order_by(Tenant.id.asc())
            ).all()
        for tenant_id in tenant_ids:
            result = dispatch_once(
                session_factory,
                redis_client,
                tenant_id=tenant_id,
                batch_size=batch_size,
                max_attempts=max_attempts,
            )
            if result["claimed"]:
                print(json.dumps({"tenant_id": tenant_id, **result}, sort_keys=True))
        if once:
            return
        time.sleep(poll_interval_seconds)
