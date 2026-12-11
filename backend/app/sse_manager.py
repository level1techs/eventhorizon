import asyncio
import json
import time
from collections import deque
from typing import AsyncGenerator, Optional


class _Subscriber:
    """One stream's pending messages.

    New-event notifications are signals ("new data, count N"), so they are
    coalesced into one pending message instead of queued one per batch:
    ``count`` adds up, ``ids`` keeps the first 50, and the descriptive fields
    come from the first batch.  Other messages queue in order, bounded.
    """

    MAX_QUEUED = 256
    MAX_IDS = 50

    def __init__(self) -> None:
        self.pending_event: Optional[dict] = None
        self.queued: deque = deque()
        self.wake = asyncio.Event()
        self.dropped = False

    def add_event(self, data: dict) -> None:
        if self.pending_event is None:
            self.pending_event = dict(data)
            self.pending_event["ids"] = list(data.get("ids") or [])[: self.MAX_IDS]
        else:
            merged = self.pending_event
            merged["count"] = int(merged.get("count") or 0) + int(data.get("count") or 0)
            room = self.MAX_IDS - len(merged["ids"])
            if room > 0:
                merged["ids"].extend(list(data.get("ids") or [])[:room])
        self.wake.set()

    def add_message(self, message: str) -> bool:
        if len(self.queued) >= self.MAX_QUEUED:
            return False
        self.queued.append(message)
        self.wake.set()
        return True

    def drop(self) -> None:
        self.dropped = True
        self.wake.set()


class SSEManager:
    HEARTBEAT_SECONDS = 15.0

    def __init__(self):
        self._subscribers: dict[int, _Subscriber] = {}
        self._counter = 0
        self._lock = asyncio.Lock()

    async def subscribe(self) -> tuple[int, _Subscriber]:
        async with self._lock:
            self._counter += 1
            subscriber = _Subscriber()
            self._subscribers[self._counter] = subscriber
            return self._counter, subscriber

    async def unsubscribe(self, sub_id: int):
        async with self._lock:
            self._subscribers.pop(sub_id, None)

    # Map backend event names to the frontend's SseMessage type field.
    _TYPE_MAP = {
        "new_event": "event",
        "finding": "finding",
        "health": "health",
        "ping": "ping",
    }

    @staticmethod
    def _frame(msg_type: str, data: dict) -> str:
        # An UNNAMED SSE event (just "data:") with the frontend's {type, data}
        # envelope: EventSource only fires onmessage for unnamed events.
        return f"data: {json.dumps({'type': msg_type, 'data': data})}\n\n"

    async def publish(self, event_type: str, data: dict):
        msg_type = self._TYPE_MAP.get(event_type, "event")
        async with self._lock:
            dead = []
            for sub_id, subscriber in self._subscribers.items():
                if msg_type == "event":
                    subscriber.add_event(data)
                elif not subscriber.add_message(self._frame(msg_type, data)):
                    # A subscriber that stopped reading is dropped, and its
                    # stream ends so the browser reconnects and refetches.
                    subscriber.drop()
                    dead.append(sub_id)
            for sub_id in dead:
                self._subscribers.pop(sub_id, None)

    async def event_stream(self) -> AsyncGenerator[str, None]:
        sub_id, subscriber = await self.subscribe()
        try:
            # Send initial heartbeat
            yield self._frame("ping", {"ts": time.time()})
            while True:
                try:
                    await asyncio.wait_for(subscriber.wake.wait(), timeout=self.HEARTBEAT_SECONDS)
                except asyncio.TimeoutError:
                    yield f": heartbeat {time.time()}\n\n"
                    continue
                subscriber.wake.clear()
                if subscriber.dropped:
                    return
                if subscriber.pending_event is not None:
                    data, subscriber.pending_event = subscriber.pending_event, None
                    yield self._frame("event", data)
                while subscriber.queued:
                    yield subscriber.queued.popleft()
        finally:
            await self.unsubscribe(sub_id)


sse_manager = SSEManager()
