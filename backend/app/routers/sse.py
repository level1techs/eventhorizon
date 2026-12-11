import logging
from fastapi import APIRouter
from fastapi.responses import StreamingResponse
from app.sse_manager import sse_manager

logger = logging.getLogger(__name__)
router = APIRouter()

@router.get(
    "/events/stream",
    summary="Event Stream",
    description="Server-Sent Events feed. Emits unnamed events with a `{type, data}` envelope: `ping` heartbeats, `event` (new ingested events), and `finding` (new findings).",
)
async def event_stream():
    return StreamingResponse(
        sse_manager.event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        }
    )


