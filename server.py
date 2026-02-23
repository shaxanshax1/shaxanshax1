#!/usr/bin/env python3
"""Simple approval server for installation requests."""

from __future__ import annotations

import argparse
import json
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional
from urllib.parse import parse_qs, urlparse


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class InstallRequest:
    request_id: str
    computer_name: str
    file_name: str
    file_path: str
    sha256: str
    size_bytes: int
    created_at: str
    status: str = "PENDING"  # PENDING | ALLOW | DENY
    note: str = ""
    decided_at: Optional[str] = None
    events: List[dict] = field(default_factory=list)


class State:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.requests: Dict[str, InstallRequest] = {}

    def create_request(self, payload: dict) -> InstallRequest:
        required = ["request_id", "computer_name", "file_name", "file_path", "sha256", "size_bytes"]
        for key in required:
            if key not in payload:
                raise ValueError(f"missing field: {key}")

        req = InstallRequest(
            request_id=payload["request_id"],
            computer_name=payload["computer_name"],
            file_name=payload["file_name"],
            file_path=payload["file_path"],
            sha256=payload["sha256"],
            size_bytes=int(payload["size_bytes"]),
            created_at=now_iso(),
        )
        with self._lock:
            self.requests[req.request_id] = req
        return req

    def list_requests(self, status: Optional[str] = None) -> List[dict]:
        with self._lock:
            items = list(self.requests.values())

        if status:
            items = [r for r in items if r.status == status]

        return [asdict(x) for x in sorted(items, key=lambda r: r.created_at, reverse=True)]

    def get_request(self, request_id: str) -> Optional[InstallRequest]:
        with self._lock:
            return self.requests.get(request_id)

    def decide(self, request_id: str, decision: str, note: str = "") -> InstallRequest:
        if decision not in {"ALLOW", "DENY"}:
            raise ValueError("decision must be ALLOW or DENY")
        with self._lock:
            req = self.requests.get(request_id)
            if not req:
                raise KeyError(request_id)
            req.status = decision
            req.note = note
            req.decided_at = now_iso()
            req.events.append({"type": "DECISION", "decision": decision, "at": req.decided_at, "note": note})
            return req

    def add_event(self, request_id: str, event_type: str, data: dict) -> InstallRequest:
        with self._lock:
            req = self.requests.get(request_id)
            if not req:
                raise KeyError(request_id)
            req.events.append({"type": event_type, "at": now_iso(), "data": data})
            return req


class Handler(BaseHTTPRequestHandler):
    state: State = State()

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)

        if parsed.path == "/health":
            self._send(HTTPStatus.OK, {"ok": True, "time": now_iso()})
            return

        if parsed.path == "/requests":
            query = parse_qs(parsed.query)
            status_filter = query.get("status", [None])[0]
            self._send(HTTPStatus.OK, {"items": self.state.list_requests(status=status_filter)})
            return

        if parsed.path == "/poll":
            query = parse_qs(parsed.query)
            request_id = query.get("request_id", [None])[0]
            if not request_id:
                self._send(HTTPStatus.BAD_REQUEST, {"error": "request_id is required"})
                return
            req = self.state.get_request(request_id)
            if not req:
                self._send(HTTPStatus.NOT_FOUND, {"error": "request not found"})
                return
            self._send(HTTPStatus.OK, {"request_id": req.request_id, "status": req.status, "note": req.note})
            return

        self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)

        try:
            data = self._json()
        except json.JSONDecodeError:
            self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid json"})
            return

        if parsed.path == "/request-install":
            try:
                req = self.state.create_request(data)
            except ValueError as exc:
                self._send(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send(HTTPStatus.CREATED, {"request": asdict(req)})
            return

        if parsed.path == "/decide":
            try:
                req = self.state.decide(
                    request_id=data["request_id"],
                    decision=data["decision"],
                    note=data.get("note", ""),
                )
            except KeyError:
                self._send(HTTPStatus.NOT_FOUND, {"error": "request not found"})
                return
            except (ValueError, TypeError) as exc:
                self._send(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send(HTTPStatus.OK, {"request": asdict(req)})
            return

        if parsed.path == "/event":
            try:
                req = self.state.add_event(
                    request_id=data["request_id"],
                    event_type=data.get("event_type", "AGENT_EVENT"),
                    data=data.get("data", {}),
                )
            except KeyError:
                self._send(HTTPStatus.NOT_FOUND, {"error": "request not found"})
                return
            self._send(HTTPStatus.OK, {"request": asdict(req)})
            return

        self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})


def main() -> None:
    parser = argparse.ArgumentParser(description="Install approval server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Server listening on http://{args.host}:{args.port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
