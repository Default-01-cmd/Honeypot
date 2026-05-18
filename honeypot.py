#!/usr/bin/env python3
"""
Small defensive TCP honeypot that mimics a minimal SSH login/session.

It never executes commands. Every command response is simulated and all
interesting activity is written as JSON Lines for later analysis.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


DEFAULT_BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
PROMPT = "admin@ubuntu:~$ "


@dataclass(frozen=True)
class ServerConfig:
    host: str
    port: int
    log_file: Path
    max_line_bytes: int
    idle_timeout: int


class JsonlLogger:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, event: str, peer: str, **fields: Any) -> None:
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "peer": peer,
            **fields,
        }
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=True) + "\n")


def clean_text(value: bytes) -> str:
    return value.decode("utf-8", errors="replace").strip("\r\n\0")


async def send(writer: asyncio.StreamWriter, text: str) -> None:
    writer.write(text.encode("utf-8", errors="replace"))
    await writer.drain()


async def read_line(
    reader: asyncio.StreamReader,
    timeout: int,
    max_line_bytes: int,
) -> str | None:
    try:
        raw = await asyncio.wait_for(reader.readline(), timeout=timeout)
    except asyncio.TimeoutError:
        return None
    if not raw:
        return None
    if len(raw) > max_line_bytes:
        raw = raw[:max_line_bytes]
    return clean_text(raw)


def fake_command_response(command: str) -> str:
    command = command.strip()
    command_name = command.split(maxsplit=1)[0] if command else ""

    responses = {
        "id": "uid=1000(admin) gid=1000(admin) groups=1000(admin),27(sudo)\r\n",
        "whoami": "admin\r\n",
        "hostname": "ubuntu\r\n",
        "pwd": "/home/admin\r\n",
        "uname": "Linux ubuntu 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux\r\n",
        "ls": "backups  deploy.sh  notes.txt\r\n",
        "cat": "cat: permission denied\r\n",
        "sudo": "[sudo] password for admin: \r\nSorry, try again.\r\n",
        "wget": "Resolving host... failed: Temporary failure in name resolution.\r\n",
        "curl": "curl: (6) Could not resolve host\r\n",
        "scp": "ssh: connect to host remote port 22: Connection timed out\r\n",
        "exit": "logout\r\n",
        "quit": "logout\r\n",
    }

    if not command:
        return ""
    if command_name in responses:
        return responses[command_name]
    return f"{command_name}: command not found\r\n"


async def handle_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    config: ServerConfig,
    logger: JsonlLogger,
) -> None:
    peer_info = writer.get_extra_info("peername")
    peer = f"{peer_info[0]}:{peer_info[1]}" if peer_info else "unknown"
    logger.write("connect", peer)

    try:
        await send(writer, DEFAULT_BANNER + "\r\n")

        client_banner = await read_line(reader, config.idle_timeout, config.max_line_bytes)
        if client_banner:
            logger.write("client_banner", peer, value=client_banner)

        await send(writer, "login as: ")
        username = await read_line(reader, config.idle_timeout, config.max_line_bytes)
        if username is None:
            logger.write("disconnect", peer, reason="no_username")
            return

        await send(writer, f"{username}@ubuntu's password: ")
        password = await read_line(reader, config.idle_timeout, config.max_line_bytes)
        if password is None:
            logger.write("disconnect", peer, reason="no_password", username=username)
            return

        logger.write("auth_attempt", peer, username=username, password=password)
        await send(writer, "\r\nWelcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n\r\n")

        while True:
            await send(writer, PROMPT)
            command = await read_line(reader, config.idle_timeout, config.max_line_bytes)
            if command is None:
                logger.write("disconnect", peer, reason="idle_or_closed", username=username)
                return

            logger.write("command", peer, username=username, command=command)
            response = fake_command_response(command)
            await send(writer, response)
            if command.strip() in {"exit", "quit", "logout"}:
                logger.write("disconnect", peer, reason="logout", username=username)
                return
    except ConnectionResetError:
        logger.write("disconnect", peer, reason="connection_reset")
    finally:
        writer.close()
        await writer.wait_closed()


async def run_server(config: ServerConfig) -> None:
    logger = JsonlLogger(config.log_file)
    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, config, logger),
        host=config.host,
        port=config.port,
    )

    sockets = ", ".join(str(sock.getsockname()) for sock in server.sockets or [])
    print(f"[+] Honeypot listening on {sockets}")
    print(f"[+] Logging to {config.log_file}")

    loop = asyncio.get_running_loop()
    stop_event = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_event.set)

    async with server:
        await stop_event.wait()
        server.close()
        await server.wait_closed()


def parse_args() -> ServerConfig:
    parser = argparse.ArgumentParser(description="Minimal Python SSH-style honeypot")
    parser.add_argument("--host", default="0.0.0.0", help="Address to bind, default: 0.0.0.0")
    parser.add_argument("--port", type=int, default=2222, help="Port to listen on, default: 2222")
    parser.add_argument("--log-file", default="logs/events.jsonl", help="JSONL log path")
    parser.add_argument("--max-line-bytes", type=int, default=4096, help="Maximum bytes per input line")
    parser.add_argument("--idle-timeout", type=int, default=180, help="Client idle timeout in seconds")
    args = parser.parse_args()

    return ServerConfig(
        host=args.host,
        port=args.port,
        log_file=Path(args.log_file),
        max_line_bytes=args.max_line_bytes,
        idle_timeout=args.idle_timeout,
    )


def main() -> None:
    config = parse_args()
    try:
        asyncio.run(run_server(config))
    except KeyboardInterrupt:
        pass
    except PermissionError as exc:
        raise SystemExit(f"Permission denied: {exc}. Use port 2222 or run with privileges for low ports.") from exc


if __name__ == "__main__":
    main()
