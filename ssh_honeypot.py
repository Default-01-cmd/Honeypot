#!/usr/bin/env python3
"""
SSH honeypot using Paramiko's server interface.

This accepts SSH password authentication, records attempted credentials and
commands, then serves a fake shell. It never executes client input.
"""

from __future__ import annotations

import argparse
import socket
import threading
from pathlib import Path

import paramiko

from honeypot import JsonlLogger, fake_command_response


PROMPT = "admin@ubuntu:~$ "


class HoneypotSshServer(paramiko.ServerInterface):
    def __init__(self, logger: JsonlLogger, peer: str) -> None:
        self.event = threading.Event()
        self.logger = logger
        self.peer = peer
        self.username = "unknown"
        self.exec_requested = False

    def check_auth_password(self, username: str, password: str) -> int:
        self.username = username
        self.logger.write("auth_attempt", self.peer, username=username, password=password)
        return paramiko.AUTH_SUCCESSFUL

    def get_allowed_auths(self, username: str) -> str:
        return "password"

    def check_channel_request(self, kind: str, chanid: int) -> int:
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(
        self,
        channel: paramiko.Channel,
        term: bytes,
        width: int,
        height: int,
        pixelwidth: int,
        pixelheight: int,
        modes: bytes,
    ) -> bool:
        self.logger.write(
            "pty_request",
            self.peer,
            username=self.username,
            term=term.decode("utf-8", errors="replace"),
            width=width,
            height=height,
        )
        return True

    def check_channel_shell_request(self, channel: paramiko.Channel) -> bool:
        self.event.set()
        return True

    def check_channel_exec_request(self, channel: paramiko.Channel, command: bytes) -> bool:
        self.exec_requested = True
        command_text = command.decode("utf-8", errors="replace")
        self.logger.write("command", self.peer, username=self.username, command=command_text)
        channel.send(fake_command_response(command_text))
        channel.send_exit_status(0)
        self.event.set()
        return True


def load_or_create_host_key(path: Path) -> paramiko.RSAKey:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return paramiko.RSAKey(filename=str(path))

    key = paramiko.RSAKey.generate(bits=2048)
    key.write_private_key_file(str(path))
    return key


def send(channel: paramiko.Channel, text: str) -> None:
    channel.send(text.encode("utf-8", errors="replace"))


def serve_shell(channel: paramiko.Channel, server: HoneypotSshServer) -> None:
    send(channel, "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n\r\n")
    send(channel, PROMPT)
    buffer = ""

    while True:
        data = channel.recv(1024)
        if not data:
            return

        text = data.decode("utf-8", errors="replace")
        for char in text:
            if char in "\r\n":
                command = buffer.strip()
                buffer = ""
                send(channel, "\r\n")
                server.logger.write("command", server.peer, username=server.username, command=command)
                if command in {"exit", "quit", "logout"}:
                    send(channel, "logout\r\n")
                    return
                send(channel, fake_command_response(command))
                send(channel, PROMPT)
            elif char in ("\x03", "\x04"):
                send(channel, "^C\r\n" + PROMPT)
                buffer = ""
            elif char in ("\x7f", "\b"):
                buffer = buffer[:-1]
            elif char.isprintable() or char == "\t":
                buffer += char


def handle_client(client: socket.socket, addr: tuple[str, int], host_key: paramiko.RSAKey, logger: JsonlLogger) -> None:
    peer = f"{addr[0]}:{addr[1]}"
    logger.write("connect", peer)

    transport = paramiko.Transport(client)
    transport.local_version = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
    transport.add_server_key(host_key)
    server = HoneypotSshServer(logger, peer)

    try:
        transport.start_server(server=server)
        channel = transport.accept(20)
        if channel is None:
            logger.write("disconnect", peer, reason="no_channel")
            return

        server.event.wait(10)
        if not server.event.is_set():
            logger.write("disconnect", peer, reason="no_shell")
            return

        if not server.exec_requested and not channel.closed:
            serve_shell(channel, server)
        logger.write("disconnect", peer, reason="closed", username=server.username)
    except Exception as exc:
        logger.write("error", peer, error=type(exc).__name__, message=str(exc))
    finally:
        transport.close()
        client.close()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SSH honeypot with fake shell")
    parser.add_argument("--host", default="0.0.0.0", help="Address to bind, default: 0.0.0.0")
    parser.add_argument("--port", type=int, default=2222, help="Port to listen on, default: 2222")
    parser.add_argument("--log-file", default="logs/ssh-events.jsonl", help="JSONL log path")
    parser.add_argument("--host-key", default="keys/ssh_host_rsa_key", help="Private host key path")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    logger = JsonlLogger(Path(args.log_file))
    host_key = load_or_create_host_key(Path(args.host_key))

    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((args.host, args.port))
    server_socket.listen(100)

    print(f"[+] SSH honeypot listening on {args.host}:{args.port}")
    print(f"[+] Logging to {args.log_file}")

    try:
        while True:
            client, addr = server_socket.accept()
            thread = threading.Thread(
                target=handle_client,
                args=(client, addr, host_key, logger),
                daemon=True,
            )
            thread.start()
    except KeyboardInterrupt:
        pass
    finally:
        server_socket.close()


if __name__ == "__main__":
    main()
