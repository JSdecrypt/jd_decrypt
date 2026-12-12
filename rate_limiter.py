# -*- coding: utf-8 -*-
"""rate_limiter.py — 串行锁 + >=3.0s 间隔 + 0.5~1.5s 抖动 + 硬配额<=3 + 熔断 + 解压。"""
import gzip
import json
import random
import threading
import time
import urllib.request
import urllib.error
import zlib
from urllib.parse import urlparse

from .config import RATE_LIMIT, CIRCUIT_BREAKER, BASE_HEADERS


class CircuitTrippedError(Exception):
    def __init__(self, reason, context=None):
        super().__init__("[circuit-breaker] " + str(reason))
        self.reason = reason
        self.context = context or None


class QuotaExceededError(Exception):
    def __init__(self, limit):
        super().__init__("[rate-limiter] request quota exceeded: " + str(limit))
        self.limit = limit


def random_jitter(min_ms, max_ms):
    return random.randint(int(min_ms), int(max_ms))


def looks_like_risk(effective_url, status_code, body_text):
    for frag in CIRCUIT_BREAKER["tripUrlFragments"]:
        if effective_url and frag in effective_url:
            return "url contains " + frag
    if status_code in CIRCUIT_BREAKER["tripStatuses"]:
        return "HTTP " + str(status_code)
    if body_text:
        for frag in CIRCUIT_BREAKER["tripBodyFragments"]:
            if frag in body_text:
                return "body contains " + frag
    return None


class RateLimiter:
    """单并发串行队列；所有真实请求必须经 request()。"""

    def __init__(self, options=None):
        o = options or {}
        self.min_interval_ms = o.get("minIntervalMs", RATE_LIMIT["minIntervalMs"])
        self.jitter_min_ms = o.get("jitterMinMs", RATE_LIMIT["jitterMinMs"])
        self.jitter_max_ms = o.get("jitterMaxMs", RATE_LIMIT["jitterMaxMs"])
        self.max_requests = o.get("maxRequestsPerRun", RATE_LIMIT["maxRequestsPerRun"])
        self.timeout_ms = o.get("requestTimeoutMs", RATE_LIMIT["requestTimeoutMs"])
        self.max_body_bytes = o.get("maxBodyBytes", RATE_LIMIT["maxBodyBytes"])
        self.used = 0
        self.tripped = False
        self.trip_context = None
        self.last_at = {}
        self.audit = []
        self._lock = threading.Lock()

    def assert_healthy(self):
        if self.tripped:
            raise CircuitTrippedError(
                (self.trip_context or {}).get("reason", "tripped"), self.trip_context)
        if self.used >= self.max_requests:
            raise QuotaExceededError(self.max_requests)

    def _wait_for_turn(self, host):
        last = self.last_at.get(host, 0)
        required = (self.min_interval_ms +
                    random_jitter(self.jitter_min_ms, self.jitter_max_ms)) / 1000.0
        elapsed = time.time() - last
        if elapsed < required:
            time.sleep(required - elapsed)

    def trip(self, reason, context):
        self.tripped = True
        self.trip_context = dict(context or {})
        self.trip_context["reason"] = reason
        raise CircuitTrippedError(reason, self.trip_context)

    def request(self, method="GET", url=None, headers=None, body=None):
        parsed = urlparse(url)
        host = parsed.hostname
        with self._lock:
            self.assert_healthy()
            self.used += 1
            self._wait_for_turn(host)
            self.last_at[host] = time.time()

            merged = dict(BASE_HEADERS)
            if headers:
                merged.update(headers)
            if body is not None and not any(k.lower() == "content-type" for k in merged):
                merged["Content-Type"] = "application/x-www-form-urlencoded"

            data = None
            if body is not None:
                data = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8")

            started = time.time()
            req = urllib.request.Request(url, data=data, headers=merged, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_ms / 1000.0) as resp:
                    raw = resp.read(self.max_body_bytes + 1)
                    status = resp.status
                    resp_headers = dict(resp.headers.items())
                    enc = str(resp_headers.get("Content-Encoding", "")).lower()
                    if enc == "gzip":
                        raw = gzip.decompress(raw)
                    elif enc == "deflate":
                        try:
                            raw = zlib.decompress(raw)
                        except zlib.error:
                            raw = zlib.decompress(raw, -zlib.MAX_WBITS)
                    elif enc == "br":
                        import brotli  # 标准库无 brotli；可选，缺失则不解压
                        raw = brotli.decompress(raw)
                    truncated = len(raw) > self.max_body_bytes
                    text = raw[:self.max_body_bytes].decode("utf-8", errors="replace")
            except urllib.error.HTTPError as e:
                raw = e.read()
                enc = str(e.headers.get("Content-Encoding", "")).lower()
                if enc == "gzip":
                    try:
                        raw = gzip.decompress(raw)
                    except Exception:
                        pass
                elif enc == "deflate":
                    try:
                        raw = zlib.decompress(raw)
                    except Exception:
                        pass
                status = e.code
                resp_headers = dict(e.headers.items())
                text = raw.decode("utf-8", errors="replace")
                truncated = False

            elapsed_ms = int((time.time() - started) * 1000)
            result = {
                "status": status, "headers": resp_headers, "body": text,
                "url": url, "redirectCount": 0, "truncated": truncated,
            }
            audit = {
                "index": self.used, "method": method, "host": host, "url": url,
                "status": status, "elapsedMs": elapsed_ms,
                "riskReason": looks_like_risk(url, status, text),
                "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            self.audit.append(audit)

            risk = audit["riskReason"]
            if risk:
                self.trip(risk, {
                    "status": status, "url": url,
                    "bodyPreview": text[:512], "headers": resp_headers,
                })

            try:
                result["json"] = json.loads(text)
            except Exception:
                result["json"] = None
            result["audit"] = audit
            return result

    def get_status(self):
        return {
            "used": self.used, "maxRequestsPerRun": self.max_requests,
            "tripped": self.tripped, "tripContext": self.trip_context,
            "audit": self.audit,
        }
