"""WebSocket alert broadcaster.

Without REDIS_URL it fans out in-process (single worker). With REDIS_URL every API process publishes to
a Redis channel and a background task in *each* process relays messages to its local sockets, so the
dashboard sees alerts regardless of which worker handled the sensor request (Phase 10).
"""
from __future__ import annotations

import asyncio
import json
import logging

from fastapi import WebSocket

log = logging.getLogger("miragenet.stream")
CHANNEL = "miragenet:alerts"


class AlertStream:
    def __init__(self):
        self.connections: set[WebSocket] = set()
        self._redis = None
        self._task: asyncio.Task | None = None

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.connections.add(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        self.connections.discard(websocket)

    async def _fan_out(self, payload: dict) -> None:
        stale: list[WebSocket] = []
        for socket in list(self.connections):
            try:
                await socket.send_json(payload)
            except Exception:
                stale.append(socket)
        for socket in stale:
            self.disconnect(socket)

    async def publish(self, payload: dict) -> None:
        if self._redis is not None:
            try:
                await self._redis.publish(CHANNEL, json.dumps(payload, default=str))
                return
            except Exception:  # Redis hiccup must never lose local alerts
                log.warning("redis publish failed; falling back to local fan-out", exc_info=True)
        await self._fan_out(payload)

    async def start(self, redis_url: str) -> None:
        if not redis_url or self._task is not None:
            return
        try:
            import redis.asyncio as aioredis  # optional dependency
            client = aioredis.from_url(redis_url, decode_responses=True)
            await client.ping()
        except Exception:
            log.warning("REDIS_URL set but Redis is unavailable; using in-process alert stream", exc_info=True)
            return
        self._redis = client
        self._task = asyncio.create_task(self._listen(client))
        log.info("alert stream using Redis fan-out")

    async def _listen(self, client) -> None:
        pubsub = client.pubsub()
        await pubsub.subscribe(CHANNEL)
        try:
            async for message in pubsub.listen():
                if message.get("type") == "message":
                    try:
                        await self._fan_out(json.loads(message["data"]))
                    except Exception:
                        log.warning("bad alert message from redis", exc_info=True)
        except asyncio.CancelledError:
            pass
        finally:
            await pubsub.close()

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
            self._task = None
        if self._redis is not None:
            await self._redis.close()
            self._redis = None


alert_stream = AlertStream()
