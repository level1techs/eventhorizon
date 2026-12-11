"""Bounded request bodies for the ingest endpoints.

Both ingest routes accept requests without admin credentials, so reading a
whole body, or inflating a gzip body, without a limit lets anyone who can
reach the collector exhaust its memory: a few megabytes of gzip can expand to
gigabytes.  The limit is the per-batch size GET /api/v1/config advertises to
forwarders.
"""
from __future__ import annotations

import zlib

from starlette.requests import Request

MAX_BATCH_BYTES = 8 * 1024 * 1024  # advertised as ingest.max_batch_bytes
# Real clients send one gzip member.  The cap keeps a body made of thousands
# of tiny members from costing quadratic work (each member re-slices the rest).
MAX_GZIP_MEMBERS = 16


class BodyTooLarge(Exception):
    """The request body, or its decompressed form, exceeds the limit."""

    def __init__(self, limit: int):
        self.limit = limit
        super().__init__(f"request body exceeds the {limit}-byte limit")


def _limit(limit: int | None) -> int:
    return MAX_BATCH_BYTES if limit is None else limit


async def read_body(request: Request, limit: int | None = None) -> bytes:
    """The request body, refused as soon as it exceeds ``limit`` bytes.

    A declared Content-Length over the limit is refused before reading; a
    chunked or misdeclared body is counted as it arrives.
    """
    limit = _limit(limit)
    declared = (request.headers.get("content-length") or "").strip()
    if declared.isdigit() and int(declared) > limit:
        raise BodyTooLarge(limit)
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise BodyTooLarge(limit)
        chunks.append(chunk)
    return b"".join(chunks)


def gunzip(data: bytes, limit: int | None = None) -> bytes:
    """Decompress a gzip body without producing more than ``limit`` bytes.

    Handles up to MAX_GZIP_MEMBERS concatenated members.  Raises BodyTooLarge
    past the limit and ValueError (or zlib.error) for malformed, truncated or
    over-fragmented input.  CPU-bound: callers on the event loop should run it
    in a worker thread.
    """
    limit = _limit(limit)
    out = bytearray()
    members = 0
    while data:
        members += 1
        if members > MAX_GZIP_MEMBERS:
            raise ValueError(f"more than {MAX_GZIP_MEMBERS} gzip members")
        member = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out += member.decompress(data, limit - len(out) + 1)
        if len(out) > limit or member.unconsumed_tail:
            raise BodyTooLarge(limit)
        if not member.eof:
            raise ValueError("truncated gzip body")
        data = member.unused_data
    return bytes(out)
