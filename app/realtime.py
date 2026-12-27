"""Lightweight WebSocket broadcast hub for live Ephemeral Ride Room coordination."""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Any

from starlette.websockets import WebSocket


class RoomHub:
    def __init__(self) -> None:
        self._connections: dict[str, set[WebSocket]] = defaultdict(set)

    async def connect(self, room_id: str, ws: WebSocket) -> int:
        await ws.accept()
        self._connections[room_id].add(ws)
        return len(self._connections[room_id])

    def disconnect(self, room_id: str, ws: WebSocket) -> None:
        conns = self._connections.get(room_id)
        if conns:
            conns.discard(ws)
            if not conns:
                self._connections.pop(room_id, None)

    def online_count(self, room_id: str) -> int:
        return len(self._connections.get(room_id, ()))

    async def broadcast(self, room_id: str, event_type: str, payload: dict[str, Any]) -> None:
        conns = list(self._connections.get(room_id, ()))
        if not conns:
            return
        message = json.dumps({"type": event_type, "payload": payload})
        dead: list[WebSocket] = []
        for ws in conns:
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(room_id, ws)


room_hub = RoomHub()
