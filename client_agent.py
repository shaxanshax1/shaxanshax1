#!/usr/bin/env python3
"""Client-side watcher agent for install approvals."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import socket
import time
import uuid
from pathlib import Path
from typing import Iterable
from urllib import error, parse, request

WATCH_EXTENSIONS = {".exe", ".msi", ".bat", ".cmd", ".ps1"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def json_request(method: str, url: str, payload: dict | None = None) -> dict:
    data = None
    headers = {"Content-Type": "application/json"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")

    req = request.Request(url=url, data=data, headers=headers, method=method)
    with request.urlopen(req, timeout=10) as resp:  # nosec B310 - trusted school LAN endpoint
        return json.loads(resp.read().decode("utf-8"))


def iter_candidates(path: Path) -> Iterable[Path]:
    for item in path.iterdir():
        if item.is_file() and item.suffix.lower() in WATCH_EXTENSIONS:
            yield item


def quarantine_file(src: Path, quarantine: Path) -> Path:
    quarantine.mkdir(parents=True, exist_ok=True)
    target = quarantine / src.name
    if target.exists():
        target = quarantine / f"{src.stem}_{int(time.time())}{src.suffix}"
    shutil.move(str(src), str(target))
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description="Install approval client agent")
    parser.add_argument("--server", required=True, help="e.g. http://127.0.0.1:8080")
    parser.add_argument("--computer", default=socket.gethostname())
    parser.add_argument("--watch-dir", default="pending_installs")
    parser.add_argument("--quarantine-dir", default="quarantine")
    parser.add_argument("--poll-seconds", type=int, default=3)
    args = parser.parse_args()

    watch_dir = Path(args.watch_dir)
    quarantine_dir = Path(args.quarantine_dir)
    watch_dir.mkdir(parents=True, exist_ok=True)
    quarantine_dir.mkdir(parents=True, exist_ok=True)

    print(f"[agent] watching: {watch_dir.resolve()}")
    print(f"[agent] quarantine: {quarantine_dir.resolve()}")

    seen: set[Path] = set()

    while True:
        for file_path in iter_candidates(watch_dir):
            if file_path in seen:
                continue
            seen.add(file_path)

            request_id = str(uuid.uuid4())
            payload = {
                "request_id": request_id,
                "computer_name": args.computer,
                "file_name": file_path.name,
                "file_path": str(file_path.resolve()),
                "sha256": sha256_file(file_path),
                "size_bytes": file_path.stat().st_size,
            }

            try:
                json_request("POST", f"{args.server}/request-install", payload)
            except error.URLError as exc:
                print(f"[agent] server unavailable, temporary block: {file_path.name} ({exc})")
                quarantine_file(file_path, quarantine_dir)
                continue

            quarantined_path = quarantine_file(file_path, quarantine_dir)
            print(f"[agent] {file_path.name} quarantined, waiting for approval (id={request_id})")

            decision = "PENDING"
            note = ""
            while decision == "PENDING":
                time.sleep(args.poll_seconds)
                try:
                    polled = json_request("GET", f"{args.server}/poll?{parse.urlencode({'request_id': request_id})}")
                    decision = polled["status"]
                    note = polled.get("note", "")
                except Exception as exc:  # noqa: BLE001
                    print(f"[agent] poll failed for {request_id}: {exc}")

            if decision == "ALLOW":
                restored_path = watch_dir / quarantined_path.name
                shutil.move(str(quarantined_path), str(restored_path))
                print(f"[agent] ALLOW: {restored_path.name} restored. note={note}")
                event_data = {"action": "restored", "path": str(restored_path.resolve()), "note": note}
            else:
                print(f"[agent] DENY: {quarantined_path.name} blocked. note={note}")
                event_data = {"action": "blocked", "path": str(quarantined_path.resolve()), "note": note}

            try:
                json_request(
                    "POST",
                    f"{args.server}/event",
                    {
                        "request_id": request_id,
                        "event_type": "AGENT_DECISION_APPLIED",
                        "data": event_data,
                    },
                )
            except Exception as exc:  # noqa: BLE001
                print(f"[agent] event send failed: {exc}")

        time.sleep(1)


if __name__ == "__main__":
    main()
