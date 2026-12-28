"""Quota-bounded in-console Auto-Ingest scheduler for passive global threat feeds."""

from __future__ import annotations

import asyncio
import os
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from app.db import count_threat_feed_last_24h, get_policies

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# Note: backend/Dockerfile only copies ./app, so scripts/ may be absent in standalone container builds.
try:
    from scripts.threat_feed_poller import (  # noqa: E402
        DEFAULT_STATE_PATH,
        GLOBAL_FEED_BUNDLE,
        _dedup_key,
        _is_recently_ingested,
        _round_robin_merge,
        _shuffle_and_diversify_bucket,
        _subnet_prefix_16,
        fetch_plain_ip_feed,
        load_dedup_state,
        normalize_ioc_to_ingest_payload,
        save_dedup_state,
    )

    _POLLER_AVAILABLE = True
    STATE_PATH = REPO_ROOT / DEFAULT_STATE_PATH
except ModuleNotFoundError:
    _POLLER_AVAILABLE = False
    STATE_PATH = REPO_ROOT / "data" / "threat_feed_state.json"


def _compute_discord_mode() -> str:
    """Return 'LIVE' only when SOAR policy is active and SOAR_WEBHOOK_URL is configured."""
    policies = get_policies()
    soar_mode = policies.get("soar_mode", "active")
    webhook_set = bool(os.getenv("SOAR_WEBHOOK_URL", "").strip())
    return "LIVE" if (soar_mode != "dry_run" and webhook_set) else "DRY RUN"


class AutoIngestScheduler:
    """Manages periodic passive threat-feed ingestion with strict quota guardrails."""

    def __init__(self) -> None:
        self.enabled: bool = False
        self.running_now: bool = False
        self.interval_seconds: int = 300
        self.batch_size: int = 10
        self.max_runs: int = 6
        self.runs_completed: int = 0
        self.daily_cap: int | None = 60
        self.next_run_at: str | None = None
        self.last_run_at: str | None = None
        self.last_run_summary: dict[str, Any] | None = None
        self.last_error: str | None = None
        self.stop_reason: str | None = None
        self._consecutive_failures: int = 0
        self._exec_lock = asyncio.Lock()
        self._stop_event = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

    def get_status(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "running_now": self.running_now,
            "interval_seconds": self.interval_seconds,
            "batch_size": self.batch_size,
            "max_runs": self.max_runs,
            "runs_completed": self.runs_completed,
            "daily_cap": self.daily_cap,
            "ingested_last_24h": count_threat_feed_last_24h(),
            "next_run_at": self.next_run_at,
            "last_run_at": self.last_run_at,
            "last_run_summary": self.last_run_summary,
            "last_error": self.last_error,
            "stop_reason": self.stop_reason,
            "discord_mode": _compute_discord_mode(),
        }

    def _execute_batch_sync(
        self,
        ingest_fn: Callable[..., dict[str, Any]],
        effective_limit: int,
    ) -> dict[str, Any]:
        """Fetch global bundle feeds, sample diverse /16 subnets, and ingest directly."""
        if not _POLLER_AVAILABLE:
            return {
                "fetched_count": 0,
                "distinct_subnets": 0,
                "feeds_used": [],
                "skipped_dedup_count": 0,
                "ingested_count": 0,
                "created_ids": [],
                "failed_count": 0,
                "error": "scripts/threat_feed_poller.py is unavailable in this environment.",
                "quota_error": False,
            }
        rng = random.SystemRandom()
        buckets: list[list[dict[str, Any]]] = []
        for f_name, f_url, f_cat in GLOBAL_FEED_BUNDLE:
            fetched = fetch_plain_ip_feed(f_url, f_name, category=f_cat)
            if fetched:
                buckets.append(_shuffle_and_diversify_bucket(fetched, rng))

        merged = _round_robin_merge(buckets)
        fetched_count = len(merged)

        if fetched_count == 0:
            return {
                "fetched_count": 0,
                "distinct_subnets": 0,
                "feeds_used": [],
                "skipped_dedup_count": 0,
                "ingested_count": 0,
                "created_ids": [],
                "failed_count": 0,
                "error": "No indicators returned from public threat feeds.",
                "quota_error": False,
            }

        state = load_dedup_state(STATE_PATH)
        fresh_unique_subnet: list[tuple[str, dict[str, Any]]] = []
        fresh_same_subnet: list[tuple[str, dict[str, Any]]] = []
        seen_subnets: set[str] = set()
        skipped_dedup = 0

        for ioc in merged:
            key = _dedup_key(ioc)
            if _is_recently_ingested(state, key, 24.0):
                skipped_dedup += 1
                continue
            prefix = _subnet_prefix_16(str(ioc.get("sip") or ioc.get("indicator") or ""))
            if prefix not in seen_subnets:
                seen_subnets.add(prefix)
                fresh_unique_subnet.append((key, ioc))
                if len(fresh_unique_subnet) >= effective_limit:
                    break
            else:
                fresh_same_subnet.append((key, ioc))

        selected = (fresh_unique_subnet + fresh_same_subnet)[:effective_limit]
        created_ids: list[str] = []
        feeds_used: set[str] = set()
        batch_subnets: set[str] = set()
        failed_count = 0
        last_err: str | None = None
        quota_error = False

        for key, ioc in selected:
            ingest_body = normalize_ioc_to_ingest_payload(ioc)
            try:
                res = ingest_fn(
                    body=ingest_body,
                    auto_triage=True,
                    is_demo=False,
                )
                alert_id = str((res.get("alert") or {}).get("alert_id") or "")
                if alert_id:
                    created_ids.append(alert_id)
                feeds_used.add(str(ioc.get("feed_name") or "threat-feed"))
                batch_subnets.add(
                    _subnet_prefix_16(str(ioc.get("sip") or ioc.get("indicator") or ""))
                )
                state[key] = {
                    "indicator_type": str(ioc.get("indicator_type", "ip")),
                    "last_ingested_at": datetime.now(timezone.utc).isoformat(),
                }
                save_dedup_state(STATE_PATH, state)
            except Exception as exc:
                failed_count += 1
                err_str = f"{type(exc).__name__}: {exc}"
                last_err = err_str
                lower = err_str.lower()
                if "429" in lower or "402" in lower or "quota" in lower or "rate limit" in lower:
                    quota_error = True
                    break

        return {
            "fetched_count": fetched_count,
            "distinct_subnets": len(batch_subnets),
            "feeds_used": sorted(feeds_used),
            "skipped_dedup_count": skipped_dedup,
            "ingested_count": len(created_ids),
            "created_ids": created_ids,
            "failed_count": failed_count,
            "error": last_err,
            "quota_error": quota_error,
        }

    async def _run_guarded_batch(
        self,
        ingest_fn: Callable[..., dict[str, Any]],
        *,
        from_scheduler: bool,
    ) -> dict[str, Any]:
        async with self._exec_lock:
            ingested_24h = count_threat_feed_last_24h()
            if self.daily_cap is not None and self.daily_cap > 0:
                remaining = self.daily_cap - ingested_24h
                if remaining <= 0:
                    if from_scheduler:
                        self.enabled = False
                        self.next_run_at = None
                        self.stop_reason = (
                            f"Daily cap reached ({ingested_24h}/{self.daily_cap} in 24h)"
                        )
                    raise RuntimeError(
                        f"Daily cap reached ({ingested_24h}/{self.daily_cap} in 24h)."
                    )
                effective_limit = min(self.batch_size, remaining)
            else:
                effective_limit = self.batch_size
            self.running_now = True
            self.last_error = None
            try:
                summary = await asyncio.to_thread(
                    self._execute_batch_sync, ingest_fn, effective_limit
                )
            except Exception as exc:
                self._consecutive_failures += 1
                self.last_error = f"{type(exc).__name__}: {exc}"
                self.last_run_at = datetime.now(timezone.utc).isoformat()
                raise
            finally:
                self.running_now = False

            self.last_run_at = datetime.now(timezone.utc).isoformat()
            err = summary.pop("error", None)
            quota_error = bool(summary.pop("quota_error", False))
            self.last_run_summary = summary

            if err:
                self.last_error = err
                self._consecutive_failures += 1
            elif summary["ingested_count"] == 0 and summary["fetched_count"] == 0:
                self._consecutive_failures += 1
                self.last_error = "No indicators returned from public threat feeds."
            else:
                self._consecutive_failures = 0

            if from_scheduler:
                self.runs_completed += 1
                updated_24h = count_threat_feed_last_24h()
                if quota_error:
                    self.enabled = False
                    self.next_run_at = None
                    self.stop_reason = f"Stopped on upstream quota/rate-limit: {err}"
                elif self._consecutive_failures >= 3:
                    self.enabled = False
                    self.next_run_at = None
                    self.stop_reason = (
                        f"Stopped after {self._consecutive_failures} consecutive batch failures"
                    )
                elif (
                    self.daily_cap is not None
                    and self.daily_cap > 0
                    and updated_24h >= self.daily_cap
                ):
                    self.enabled = False
                    self.next_run_at = None
                    self.stop_reason = (
                        f"Daily cap reached ({updated_24h}/{self.daily_cap} in 24h)"
                    )
                elif self.runs_completed >= self.max_runs:
                    self.enabled = False
                    self.next_run_at = None
                    self.stop_reason = (
                        f"Completed max_runs ({self.runs_completed}/{self.max_runs})"
                    )

            return self.get_status()

    async def _loop(
        self,
        run_immediately: bool,
        ingest_fn: Callable[..., dict[str, Any]],
    ) -> None:
        try:
            first_tick = True
            while self.enabled:
                if first_tick and not run_immediately:
                    self.next_run_at = (
                        datetime.now(timezone.utc)
                        + timedelta(seconds=self.interval_seconds)
                    ).isoformat()
                    try:
                        await asyncio.wait_for(
                            self._stop_event.wait(), timeout=float(self.interval_seconds)
                        )
                        break
                    except asyncio.TimeoutError:
                        pass
                first_tick = False
                if not self.enabled:
                    break

                try:
                    await self._run_guarded_batch(ingest_fn, from_scheduler=True)
                except RuntimeError as exc:
                    self.last_error = str(exc)
                    self.enabled = False
                    self.next_run_at = None
                    self.stop_reason = self.stop_reason or str(exc)
                    break
                except Exception as exc:
                    self.last_error = f"{type(exc).__name__}: {exc}"
                    if self._consecutive_failures >= 3:
                        self.enabled = False
                        self.next_run_at = None
                        self.stop_reason = (
                            f"Stopped after {self._consecutive_failures} consecutive failures"
                        )
                        break

                if not self.enabled:
                    break

                self.next_run_at = (
                    datetime.now(timezone.utc)
                    + timedelta(seconds=self.interval_seconds)
                ).isoformat()
                try:
                    await asyncio.wait_for(
                        self._stop_event.wait(), timeout=float(self.interval_seconds)
                    )
                    break
                except asyncio.TimeoutError:
                    continue
        except asyncio.CancelledError:
            self.enabled = False
            self.next_run_at = None

    async def start(
        self,
        *,
        interval_seconds: int,
        batch_size: int,
        max_runs: int,
        daily_cap: int | None,
        run_immediately: bool,
        ingest_fn: Callable[..., dict[str, Any]],
    ) -> dict[str, Any]:
        if not (120 <= interval_seconds <= 3600):
            raise ValueError("interval_seconds must be between 120 and 3600.")
        if not (1 <= batch_size <= 15):
            raise ValueError("batch_size must be between 1 and 15.")
        if not (1 <= max_runs <= 24):
            raise ValueError("max_runs must be between 1 and 24.")
        if daily_cap is not None and not (0 <= daily_cap <= 1000):
            raise ValueError("daily_cap must be 0/None (Unlimited) or between 1 and 1000.")

        await self.stop(reason=None)

        self.interval_seconds = interval_seconds
        self.batch_size = batch_size
        self.max_runs = max_runs
        self.daily_cap = None if (daily_cap is None or daily_cap == 0) else daily_cap
        self.runs_completed = 0
        self.stop_reason = None
        self.last_error = None
        self._consecutive_failures = 0
        self.enabled = True
        self._stop_event.clear()

        if not run_immediately:
            self.next_run_at = (
                datetime.now(timezone.utc) + timedelta(seconds=interval_seconds)
            ).isoformat()
        else:
            self.next_run_at = datetime.now(timezone.utc).isoformat()

        self._task = asyncio.create_task(self._loop(run_immediately, ingest_fn))
        return self.get_status()

    async def stop(self, reason: str | None = "Stopped by operator") -> dict[str, Any]:
        self.enabled = False
        self.next_run_at = None
        if reason is not None:
            self.stop_reason = reason
        self._stop_event.set()
        if self._task and not self._task.done():
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._task = None
        return self.get_status()

    async def run_now(
        self,
        ingest_fn: Callable[..., dict[str, Any]],
        *,
        daily_cap: int | None = None,
        update_cap: bool = False,
    ) -> dict[str, Any]:
        if self._exec_lock.locked() or self.running_now:
            raise RuntimeError("An Auto-Ingest batch is already running.")
        if update_cap:
            if daily_cap is not None and not (0 <= daily_cap <= 1000):
                raise ValueError("daily_cap must be 0/None (Unlimited) or between 1 and 1000.")
            self.daily_cap = None if (daily_cap is None or daily_cap == 0) else daily_cap
        return await self._run_guarded_batch(ingest_fn, from_scheduler=False)

    async def shutdown(self) -> None:
        await self.stop(reason="Server shutdown")


auto_ingest_scheduler = AutoIngestScheduler()

