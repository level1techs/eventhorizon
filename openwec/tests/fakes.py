"""Test doubles for the bridge: a fake collector and OpenWEC-shaped lines."""
from __future__ import annotations

import asyncio
import datetime
import json
import ssl
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bridge  # noqa: E402


def owec_line(record_id=1, host="HOST-1", event_id=4624, channel="Security", message="msg") -> bytes:
    """One line as OpenWEC 0.3.0 writes it to its Tcp output."""
    event = {
        "System": {
            "Provider": {"Name": "Microsoft-Windows-Security-Auditing"},
            "EventID": event_id,
            "Level": 0,
            "TimeCreated": "2026-12-10T05:00:00.0000000Z",
            "EventRecordID": record_id,
            "Channel": channel,
            "Computer": host,
        },
        "RenderingInfo": {"Message": message, "Level": "Information"},
        "OpenWEC": {
            "IpAddress": "192.0.2.10",
            "TimeReceived": "2026-12-10T05:00:01+00:00",
            "Principal": host.lower(),
            "Subscription": {"Name": "eventhorizon-all"},
        },
    }
    return (json.dumps(event) + "\n").encode("utf-8")


def issue_tls_material(directory: Path, name: str = "eventhorizon"):
    """A CA and a server certificate for ``name``, shaped like the collector's.

    Returns (ca.pem path, server SSLContext).  Requires ``cryptography``.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Collector CA")])
    ca_usage = x509.KeyUsage(
        digital_signature=True, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
        encipher_only=False, decipher_only=False,
    )
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(ca_usage, critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    server_usage = x509.KeyUsage(
        digital_signature=True, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
        encipher_only=False, decipher_only=False,
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(ca_name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(server_usage, critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    directory.mkdir(parents=True, exist_ok=True)
    ca_path = directory / "ca.pem"
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    cert_path, key_path = directory / "server-cert.pem", directory / "server-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    return ca_path, context


class FakeCollector:
    """The collector's ingest route, in a thread, with programmable answers.

    ``responder(request)`` returns ``(status, headers, body)``; the default
    accepts everything.  Requests are recorded with their parsed JSON.
    HTTP/1.1 keep-alive is on, so connections can be counted.  With an
    ``ssl_context`` it serves HTTPS.
    """

    def __init__(self, ssl_context=None):
        self.lock = threading.Lock()
        self.requests: list[SimpleNamespace] = []
        self.connections = 0
        self.responder = self.accept
        collector = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self):
                super().setup()
                with collector.lock:
                    collector.connections += 1

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                try:
                    parsed = json.loads(body)
                except ValueError:
                    parsed = None
                request = SimpleNamespace(
                    body=body, json=parsed, headers=dict(self.headers), at=time.monotonic(),
                    heartbeat=isinstance(parsed, dict) and parsed.get("heartbeat") is True,
                    events=parsed if isinstance(parsed, list) else [],
                )
                status, headers, payload = collector.responder(request)
                request.status = status
                request.ok = 200 <= status < 300
                with collector.lock:
                    collector.requests.append(request)
                data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.scheme = "http"
        if ssl_context is not None:
            self.httpd.socket = ssl_context.wrap_socket(self.httpd.socket, server_side=True)
            self.scheme = "https"
        self.thread = threading.Thread(
            target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()

    @property
    def url(self) -> str:
        return f"{self.scheme}://127.0.0.1:{self.httpd.server_address[1]}/api/v1/events/ingest"

    @staticmethod
    def accept(request):
        if request.heartbeat:
            return 200, {}, {"status": "ok", "heartbeat": True}
        return 200, {}, {"status": "ok", "inserted": len(request.events)}

    def delivered(self) -> list[dict]:
        """Events in requests that were answered 2xx, in arrival order."""
        with self.lock:
            requests = list(self.requests)
        return [event for request in requests if request.ok for event in request.events]

    def event_requests(self) -> list[SimpleNamespace]:
        with self.lock:
            return [request for request in self.requests if not request.heartbeat]

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


class BridgeTestCase(unittest.IsolatedAsyncioTestCase):
    """Runs an EventBridge against a FakeCollector with fast timings."""

    async def asyncSetUp(self):
        self.collector = FakeCollector()
        self.tmp = tempfile.TemporaryDirectory()
        self.quarantine_file = Path(self.tmp.name) / "quarantine.ndjson"
        self.bridge = None
        self.run_task = None
        self.writers = []

    async def asyncTearDown(self):
        for writer in self.writers:
            writer.close()
        if self.run_task is not None and not self.run_task.done():
            self.stop.set()
            try:
                await asyncio.wait_for(self.run_task, 10)
            except BaseException:  # noqa: BLE001 - teardown must not mask the test result
                self.run_task.cancel()
        self.collector.close()
        self.tmp.cleanup()

    def make_config(self, **overrides) -> bridge.Config:
        values = dict(
            target_url=self.collector.url,
            listen_host="127.0.0.1",
            listen_port=0,
            batch_size=1,
            batch_interval=0.05,
            max_queue=4,
            quarantine_file=str(self.quarantine_file),
            drain_seconds=3.0,
            request_timeout=5.0,
            backoff_min=0.01,
            backoff_max=0.05,
            hold_interval=0.05,
            summary_interval=60.0,
        )
        values.update(overrides)
        return bridge.Config(**values)

    async def start_bridge(self, wait=True, **overrides):
        self.bridge = bridge.EventBridge(self.make_config(**overrides))
        self.stop = asyncio.Event()
        self.run_task = asyncio.create_task(self.bridge.run(self.stop))
        if wait:
            await asyncio.wait_for(self.bridge.listening.wait(), 5)
        return self.bridge

    async def stop_bridge(self, timeout=10):
        self.stop.set()
        await asyncio.wait_for(self.run_task, timeout)

    async def connect(self):
        port = self.bridge.server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        self.writers.append(writer)
        return reader, writer

    async def send(self, writer, data: bytes):
        writer.write(data)
        await writer.drain()

    async def wait_for(self, predicate, timeout=5.0) -> bool:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while loop.time() < deadline:
            if predicate():
                return True
            await asyncio.sleep(0.02)
        return predicate()

    def record_ids(self) -> list:
        return [event.get("record_id") for event in self.collector.delivered()]

    def quarantined(self) -> list[dict]:
        if not self.quarantine_file.exists():
            return []
        return [json.loads(line) for line in self.quarantine_file.read_text().splitlines()]
