"""Byte-preserving local transport for offline task containers.

The host Unix listener connects only to an already selected loopback HTTP gate.
The container loopback listener connects only to that mounted Unix socket. This
does not create provider responses or authorize requests; the external gate does.
"""
from __future__ import annotations

import os
from pathlib import Path
import select
import socket
import socketserver
import threading
from urllib.parse import urlsplit


class Relay:
    def __init__(self, listener, connect):
        self.lock = threading.Lock()
        self.connections = set()
        self.connect = connect
        owner = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                peer = owner.connect()
                with owner.lock:
                    owner.connections.update((self.request, peer))
                try:
                    sources = [self.request, peer]
                    while sources:
                        ready, _, _ = select.select(sources, [], [], 1)
                        for source in ready:
                            data = source.recv(65536)
                            target = peer if source is self.request else self.request
                            if not data:
                                sources.remove(source)
                                target.shutdown(socket.SHUT_WR)
                            else:
                                target.sendall(data)
                except (ConnectionError, OSError):
                    pass
                finally:
                    with owner.lock:
                        owner.connections.difference_update((self.request, peer))
                    peer.close()

        kind, address = listener
        server_type = socketserver.ThreadingUnixStreamServer if kind == "unix" else socketserver.ThreadingTCPServer
        self.server = server_type(address, Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=.05), daemon=True)
        self.thread.start()

    @classmethod
    def host(cls, path, gate_url):
        parsed = urlsplit(gate_url)
        if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or not parsed.port or parsed.username or parsed.password:
            raise ValueError("offline container relay requires the selected local HTTP gate")
        path = Path(path)
        if path.exists() or path.is_symlink():
            raise FileExistsError("owned transport socket exists")
        if len(os.fsencode(path)) >= 104:
            raise ValueError("owned transport Unix socket path is too long")
        def connect():
            peer = socket.create_connection(("127.0.0.1", parsed.port), timeout=10)
            peer.settimeout(None)
            return peer
        result = cls(("unix", str(path)), connect)
        path.chmod(0o600)
        result.socket_path = path
        return result

    @classmethod
    def container(cls, path):
        def connect():
            peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            peer.settimeout(10)
            peer.connect(str(path))
            peer.settimeout(None)
            return peer
        result = cls(("tcp", ("127.0.0.1", 0)), connect)
        result.base_url = "http://127.0.0.1:" + str(result.server.server_address[1]) + "/v1"
        return result

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        with self.lock:
            for connection in list(self.connections):
                try:
                    connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                connection.close()
        self.thread.join(timeout=3)
        if hasattr(self, "socket_path"):
            self.socket_path.unlink(missing_ok=True)
