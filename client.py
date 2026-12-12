# -*- coding: utf-8 -*-
"""client.py — api.m.jd.com Color 网关客户端（强注入 Origin/Referer，对齐 pure_node/client.js）。"""
import json
import os
import time
from urllib.parse import urlencode

from .config import BASE_HEADERS, ORIGIN, REFERER, RATE_LIMIT, CACHE_DIR
from .rate_limiter import RateLimiter
from .cookie_jar import CookieJar


def build_query(params):
    return urlencode(params)


class JdGatewayClient:
    def __init__(self, options=None):
        o = options or {}
        self.limiter = RateLimiter({
            "minIntervalMs": max(o.get("minIntervalMs", 0) or 0, RATE_LIMIT["minIntervalMs"]),
            "jitterMinMs": RATE_LIMIT["jitterMinMs"],
            "jitterMaxMs": RATE_LIMIT["jitterMaxMs"],
            "maxRequestsPerRun": min(
                o.get("maxRequestsPerRun", RATE_LIMIT["maxRequestsPerRun"]),
                RATE_LIMIT["maxRequestsPerRun"]),
            "requestTimeoutMs": RATE_LIMIT["requestTimeoutMs"],
            "maxBodyBytes": RATE_LIMIT["maxBodyBytes"],
        })
        self.cookie = o.get("cookie") or ""
        self.user_agent = o.get("userAgent") or BASE_HEADERS["User-Agent"]
        persist = False if o.get("persistCookies") is False else True
        self.jar = CookieJar({
            "domain": ".jd.com",
            "persistPath": (o.get("persistPath") or os.path.join(CACHE_DIR, "jd_cookies.json")) if persist else None,
        })
        if self.cookie:
            for pair in self.cookie.split(";"):
                eq = pair.find("=")
                if eq > 0:
                    self.jar.set(pair[:eq].strip(), pair[eq + 1:].strip(), {"ttlSec": 86400})

    def base_headers(self, extra=None):
        h = dict(BASE_HEADERS)
        h["User-Agent"] = self.user_agent
        h["Origin"] = ORIGIN
        h["Referer"] = REFERER
        ck = self.jar.header() or self.cookie
        if ck:
            h["Cookie"] = ck
        if extra:
            h.update(extra)
        return h

    def _absorb(self, res):
        try:
            self.jar.absorb_response(res.get("headers"))
        except Exception:
            pass
        return res

    def get_feed(self, body, t, h5st, uuid, appid="www-jd-com", function_id="pc_home_feed"):
        query = build_query({
            "appid": appid, "client": "pc", "clientVersion": "1.0.0",
            "t": t, "uuid": uuid, "body": body, "functionId": function_id, "h5st": h5st,
        })
        res = self.limiter.request(
            method="GET", url="https://api.m.jd.com/?" + query,
            headers=self.base_headers({"Sec-Fetch-Site": "same-site"}))
        return self._absorb(res)

    def post_api(self, params, extra_headers=None):
        body = build_query(params)
        res = self.limiter.request(
            method="POST", url="https://api.m.jd.com/api",
            headers=self.base_headers(extra_headers or {}), body=body)
        return self._absorb(res)

    def probe_relwords(self, keyword="", uuid=None, t=None):
        query = build_query({
            "appid": "search-pc-java", "functionId": "pc_search_relwords",
            "client": "pc", "clientVersion": "1.0.0", "loginType": "3",
            "uuid": uuid or "", "keyword": keyword, "num": "10",
            "rettype": "json", "type_name": "relsearch",
            "body": json.dumps({"keyword": keyword}),
            "t": t or str(int(time.time() * 1000)),
        })
        res = self.limiter.request(
            method="GET", url="https://api.m.jd.com/api?" + query,
            headers=self.base_headers({"Sec-Fetch-Site": "same-site"}))
        return self._absorb(res)

    def status(self):
        s = self.limiter.get_status()
        s["cookies"] = self.jar.size()
        s["sdtoken"] = "present" if self.jar.get("sdtoken") else "absent"
        return s
