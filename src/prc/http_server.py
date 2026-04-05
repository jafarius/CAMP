"""HTTP REST API for the PRC transparency log server."""

import json
import logging
import time
from collections import defaultdict
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Any, Callable, Dict, Optional, Tuple
from urllib.parse import urlparse, parse_qs

from prc.server import LogServer
from prc.metrics import (
    metrics,
    prc_verifications_total,
    prc_verifications_failed,
    prc_assertions_verified_total,
    prc_assertions_failed_total,
    prc_log_entries_total,
    prc_log_entry_type_total,
    prc_verification_duration_seconds,
)

logger = logging.getLogger(__name__)


class RateLimiter:
    def __init__(self, max_requests: int = 60, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._requests: Dict[str, list] = defaultdict(list)

    def allow(self, client_ip: str) -> bool:
        now = time.time()
        self._requests[client_ip] = [
            t for t in self._requests[client_ip] if now - t < self.window_seconds
        ]
        if len(self._requests[client_ip]) >= self.max_requests:
            return False
        self._requests[client_ip].append(now)
        return True


class APIKeyAuth:
    def __init__(self, api_keys: Optional[Dict[str, str]] = None):
        self._keys = api_keys or {}

    def validate(self, token: str) -> Optional[str]:
        return self._keys.get(token)

    def add_key(self, token: str, identity: str) -> None:
        self._keys[token] = identity


class PRCRequestHandler(BaseHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        self.server_instance = kwargs.pop("server_instance", None)
        self.rate_limiter = kwargs.pop("rate_limiter", None)
        self.auth = kwargs.pop("auth", None)
        super().__init__(*args, **kwargs)

    def log_message(self, format, *args):
        logger.info("%s - %s", self.client_address[0], format % args)

    def _send_json(self, status: int, data: Any):
        body = json.dumps(data, indent=2, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length)

    def _check_rate_limit(self) -> bool:
        if self.rate_limiter and not self.rate_limiter.allow(self.client_address[0]):
            self._send_json(429, {"error": "Rate limit exceeded"})
            return False
        return True

    def _check_auth(self, write=False) -> bool:
        if not self.auth or not self.auth._keys:
            return True
        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:]
            identity = self.auth.validate(token)
            if identity:
                return True
        self._send_json(401, {"error": "Unauthorized"})
        return False

    def do_GET(self):
        if not self._check_rate_limit():
            return
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        params = parse_qs(parsed.query)

        if path == "/health":
            self._handle_health()
        elif path == "/metrics":
            self._handle_metrics()
        elif path == "/log/sth":
            self._handle_get_sth()
        elif path.startswith("/log/entry"):
            index = int(params.get("index", [0])[0])
            self._handle_get_entry(index)
        elif path.startswith("/log/entries"):
            self._handle_query_entries(params)
        elif path.startswith("/identity/"):
            identity_id = path.split("/identity/")[1]
            self._handle_get_identity(identity_id)
        elif path.startswith("/manifest/"):
            asset_id = path.split("/manifest/")[1]
            self._handle_get_manifest(asset_id)
        elif path.startswith("/assertions/"):
            asset_id = path.split("/assertions/")[1]
            self._handle_get_assertions(asset_id)
        elif path == "/log/sth/history":
            limit = int(params.get("limit", [10])[0])
            self._handle_sth_history(limit)
        else:
            self._send_json(404, {"error": "Not found"})

    def do_POST(self):
        if not self._check_rate_limit():
            return
        if not self._check_auth(write=True):
            return
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")

        if path == "/log/submit":
            self._handle_submit()
        elif path == "/log/batch":
            self._handle_batch()
        elif path == "/identity":
            self._handle_register_identity()
        elif path == "/manifest":
            self._handle_register_manifest()
        elif path == "/assertion":
            self._handle_register_assertion()
        else:
            self._send_json(404, {"error": "Not found"})

    def _handle_health(self):
        self._send_json(
            200,
            {
                "status": "healthy",
                "log_size": self.server_instance.get_size(),
                "timestamp": time.time(),
            },
        )

    def _handle_metrics(self):
        body = metrics.to_prometheus_text().encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle_get_sth(self):
        sth = self.server_instance.get_sth()
        self._send_json(200, sth.to_dict())

    def _handle_get_entry(self, index: int):
        entry = self.server_instance.get_entry(index)
        if entry:
            self._send_json(200, entry)
        else:
            self._send_json(404, {"error": "Entry not found"})

    def _handle_query_entries(self, params):
        kwargs = {}
        if "type" in params:
            kwargs["object_type"] = params["type"][0]
        if "start" in params:
            kwargs["start_index"] = int(params["start"][0])
        if "end" in params:
            kwargs["end_index"] = int(params["end"][0])
        if "limit" in params:
            kwargs["limit"] = int(params["limit"][0])
        entries = self.server_instance.query_entries(**kwargs)
        self._send_json(200, entries)

    def _handle_get_identity(self, identity_id: str):
        identity = self.server_instance.get_identity(identity_id)
        if identity:
            self._send_json(200, identity)
        else:
            self._send_json(404, {"error": "Identity not found"})

    def _handle_get_manifest(self, asset_id: str):
        manifest = self.server_instance.get_manifest(asset_id)
        if manifest:
            self._send_json(200, manifest)
        else:
            self._send_json(404, {"error": "Manifest not found"})

    def _handle_get_assertions(self, asset_id: str):
        assertions = self.server_instance.get_assertions_for_asset(asset_id)
        self._send_json(200, assertions)

    def _handle_sth_history(self, limit: int):
        history = self.server_instance.get_sth_history(limit)
        self._send_json(200, history)

    def _handle_submit(self):
        try:
            body = json.loads(self._read_body())
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON"})
            return
        obj = body.get("object")
        obj_type = body.get("type", "unknown")
        if obj is None:
            self._send_json(400, {"error": "Missing 'object' field"})
            return
        result = self.server_instance.submit(obj, obj_type)
        prc_log_entries_total.inc()
        prc_log_entry_type_total.inc(labels={"type": obj_type})
        self._send_json(201, result)

    def _handle_batch(self):
        try:
            body = json.loads(self._read_body())
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON"})
            return
        items = body.get("items", [])
        if not items:
            self._send_json(400, {"error": "Empty batch"})
            return
        parsed = [(item["object"], item.get("type", "unknown")) for item in items]
        results = self.server_instance.submit_batch(parsed)
        prc_log_entries_total.inc(len(results))
        self._send_json(201, results)

    def _handle_register_identity(self):
        try:
            body = json.loads(self._read_body())
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON"})
            return
        result = self.server_instance.register_identity(body)
        self._send_json(201, result)

    def _handle_register_manifest(self):
        try:
            body = json.loads(self._read_body())
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON"})
            return
        result = self.server_instance.register_manifest(body)
        self._send_json(201, result)

    def _handle_register_assertion(self):
        try:
            body = json.loads(self._read_body())
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON"})
            return
        result = self.server_instance.register_assertion(body)
        self._send_json(201, result)


def create_handler(server_instance, rate_limiter, auth):
    def handler(*args, **kwargs):
        kwargs["server_instance"] = server_instance
        kwargs["rate_limiter"] = rate_limiter
        kwargs["auth"] = auth
        return PRCRequestHandler(*args, **kwargs)

    return handler


def run_server(
    host: str = "0.0.0.0",
    port: int = 8080,
    db_path: str = "prc_log.db",
    server_key_hex: Optional[str] = None,
    api_keys: Optional[Dict[str, str]] = None,
    rate_limit: int = 60,
    rate_window: int = 60,
):
    server_instance = LogServer(db_path, server_key_hex)
    rate_limiter = RateLimiter(rate_limit, rate_window)
    auth = APIKeyAuth(api_keys)
    handler = create_handler(server_instance, rate_limiter, auth)
    httpd = HTTPServer((host, port), handler)
    logger.info("PRC log server running on %s:%d", host, port)
    print(f"PRC log server running on {host}:{port}")
    print(f"Database: {db_path}")
    print(f"Public key: {server_instance.server_public_key_hex}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        logger.info("Server shutting down")
        httpd.shutdown()
