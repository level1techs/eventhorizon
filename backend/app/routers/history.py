"""Verify the triage history hash chain.

``POST /api/v1/history/verify`` walks both chains from genesis with the
offline command's own function (app.history_verify), in a worker thread on
a read-only connection, one walk at a time.  It writes nothing.  Like every
/api/v1 route outside the public allow-list, it needs a signed-in caller.
"""
import logging

from fastapi import APIRouter, Body, HTTPException

from app import history
from app.database import get_db_path
from app.history_verify import Refused, make_anchor

logger = logging.getLogger(__name__)
router = APIRouter()


def _anchors(payload) -> list[dict]:
    if payload is None:
        return []
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="the body must be a JSON object")
    raw = payload.get("anchors")
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise HTTPException(status_code=400, detail="anchors must be a list")
    if len(raw) > history.MAX_ANCHORS:
        raise HTTPException(status_code=400,
                            detail=f"at most {history.MAX_ANCHORS} anchors ({len(raw)} given)")
    anchors = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise HTTPException(status_code=400, detail=f"anchor {index} must be an object")
        try:
            anchors.append(make_anchor(item.get("table"), item.get("id"), item.get("hash"),
                                       item.get("chain")))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"anchor {index}: {exc}") from None
    return anchors


@router.post(
    "/history/verify",
    summary="Verify History",
    description=(
        "Walk the finding history and benign rule version chains from genesis: "
        "gapless ids, each row's link to the one before, and each row's SHA-384 "
        "hash. Optional body `{\"anchors\": [{\"table\", \"id\", \"hash\"}, ...]}` "
        "(at most 100): heads recorded elsewhere, each reported as `on_chain`, "
        "`not_on_chain`, `beyond_head` or `unverifiable`. `result` is `ok` only "
        "when every table is consistent and every anchor is on the chain. The "
        "answer has the offline command's structure, and its `claims` say what "
        "a result shows and what it does not. Writes nothing."
    ),
)
async def verify_history(payload=Body(default=None)):
    anchors = _anchors(payload)
    try:
        return await history.run_verify(await get_db_path(), anchors)
    except Refused as exc:
        raise HTTPException(status_code=503, detail=f"the history cannot be read: {exc}") from None
