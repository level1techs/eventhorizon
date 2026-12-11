"""Housekeeping/retention admin endpoints."""
import logging

from fastapi import APIRouter, Query

from app.config import settings
from app.housekeeping import purge_old

logger = logging.getLogger(__name__)
router = APIRouter()


@router.delete(
    "/housekeeping/purge",
    summary="Purge old events",
    description=(
        "Time-based retention: delete routine informational events older than "
        "`info_days` and all other events (evidence-class and warning-or-higher) "
        "older than `important_days`, which is never shorter than `info_days`. "
        "Both default to the configured retention, the same windows the hourly "
        "housekeeping pass uses. "
        "Events behind open or acknowledged findings are held; `held_events` "
        "counts the rows past their window that were kept for that reason. Use "
        "`dry_run=true` to preview counts without deleting."
    ),
)
async def purge(
    info_days: int | None = Query(None, ge=1, le=366),
    important_days: int | None = Query(None, ge=1, le=3660),
    source_computer: str | None = Query(None),
    dry_run: bool = Query(False),
):
    if info_days is None:
        info_days = settings.info_retention_days
    if important_days is None:
        important_days = settings.important_retention_days
    counts = await purge_old(info_days, important_days, source_computer, dry_run)
    return {"status": "ok", "dry_run": dry_run, **counts}


@router.post(
    "/housekeeping/collapse",
    summary="Collapse repeated noise events (removed)",
    description=(
        "Repetition collapse has been removed: it kept one row per signature "
        "and hour and deleted the rest, although the signature ignored the "
        "event content, so distinct evidence was destroyed. The endpoint "
        "remains for compatibility, deletes nothing and answers "
        "`status: disabled`."
    ),
)
async def collapse(
    source_computer: str | None = Query(None),
    dry_run: bool = Query(False),
):
    return {
        "status": "disabled",
        "detail": "Repetition collapse has been removed; no events were deleted.",
        "repeats_deleted": 0,
        "dry_run": dry_run,
    }
