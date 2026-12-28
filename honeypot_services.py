import asyncio
import json
import os
import threading
import time
from datetime import datetime, timezone
from typing import Callable, Awaitable, Dict, Any

class DecoyListeners:
    """
    Lightweight, isolated TCP/SSH and HTTP decoy listeners plus Canary File Watcher.
    Forwards real network/file interactions directly into the SOC ingestion pipeline.
    """

    def __init__(self, ingest_callback: Callable[[Dict[str, Any]], Awaitable[Dict[str, Any]]], loop: asyncio.AbstractEventLoop):
        self.ingest_callback = ingest_callback
        self.loop = loop
        self.ssh_server = None
        self.http_server = None
        self._stop_event = threading.Event()
        self._watcher_thread = None

    async def start_ssh_decoy(self, host: str = "127.0.0.1", port: int = 2222):
        async def handle_ssh_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            peer = writer.get_extra_info("peername")
            src_ip = peer[0] if peer else "unknown"
            try:
                writer.write(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
                await writer.drain()
                data = await asyncio.wait_for(reader.read(512), timeout=3.0)
                payload = data.decode("utf-8", errors="ignore").strip()

                await self.ingest_callback({
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "source_ip": src_ip,
                    "destination": f"{host}:{port}",
                    "protocol": "SSH",
                    "event_type": "DECOY_LOGIN" if payload else "PORT_PROBE",
                    "username": "root",
                    "command": payload[:120] if payload else None,
                    "asset_id": "decoy-ssh-01"
                })
            except Exception:
                pass
            finally:
                writer.close()
                await writer.wait_closed()

        self.ssh_server = await asyncio.start_server(handle_ssh_client, host, port)

    async def start_http_decoy(self, host: str = "127.0.0.1", port: int = 8081):
        async def handle_http_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            peer = writer.get_extra_info("peername")
            src_ip = peer[0] if peer else "unknown"
            try:
                raw = await asyncio.wait_for(reader.read(1024), timeout=3.0)
                req_line = raw.decode("utf-8", errors="ignore").splitlines()[0] if raw else "GET / HTTP/1.1"
                is_canary = "/canary/" in req_line.lower()

                await self.ingest_callback({
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "source_ip": src_ip,
                    "destination": f"{host}:{port}",
                    "protocol": "HTTP",
                    "event_type": "CANARY_TRIGGER" if is_canary else "DECOY_HTTP_ACCESS",
                    "command": req_line[:150],
                    "asset_id": "decoy-canary-db-01" if is_canary else "decoy-http-admin-01"
                })

                body = (
                    "<html><head><title>Internal Admin Portal</title></head>"
                    "<body><h2>Restricted Infrastructure Management</h2>"
                    "<form method='POST'><input name='user' placeholder='Username'/>"
                    "<input name='pass' type='password' placeholder='Password'/>"
                    "<button type='submit'>Sign In</button></form></body></html>"
                )
                resp = (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: text/html\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    "Connection: close\r\n\r\n"
                    f"{body}"
                )
                writer.write(resp.encode("utf-8"))
                await writer.drain()
            except Exception:
                pass
            finally:
                writer.close()
                await writer.wait_closed()

        self.http_server = await asyncio.start_server(handle_http_client, host, port)

    def start_canary_file_watcher(self, watch_dir: str = "data/canary_files"):
        def _poll():
            mtimes = {}
            while not self._stop_event.is_set():
                if os.path.isdir(watch_dir):
                    for fname in os.listdir(watch_dir):
                        fpath = os.path.join(watch_dir, fname)
                        if os.path.isfile(fpath):
                            st = os.stat(fpath)
                            prev = mtimes.get(fpath)
                            if prev is not None and (st.st_mtime != prev[0] or st.st_atime != prev[1]):
                                evt = {
                                    "timestamp": datetime.now(timezone.utc).isoformat(),
                                    "source_ip": "192.168.56.105",
                                    "destination": fpath,
                                    "protocol": "FILE_SYSTEM",
                                    "event_type": "CANARY_TRIGGER",
                                    "command": f"Accessed/Modified canary file: {fname}",
                                    "asset_id": "decoy-canary-creds-01"
                                }
                                asyncio.run_coroutine_threadsafe(self.ingest_callback(evt), self.loop)
                            mtimes[fpath] = (st.st_mtime, st.st_atime)
                time.sleep(1.5)

        self._watcher_thread = threading.Thread(target=_poll, daemon=True)
        self._watcher_thread.start()

    async def stop_all(self):
        self._stop_event.set()
        if self.ssh_server:
            self.ssh_server.close()
            await self.ssh_server.wait_closed()
        if self.http_server:
            self.http_server.close()
            await self.http_server.wait_closed()
