# -*- coding: utf-8 -*-
"""cookie_jar.py — Cookie 持久化 + x-rp-sdtoken 解析（对齐 pure_node/cookie_jar.js）。"""
import json
import os
import re
import time


class CookieJar:
    def __init__(self, options=None):
        o = options or {}
        self.cookies = {}  # name -> {name,value,domain,path,expires,secure}
        self.domain = o.get("domain", ".jd.com")
        self.persist_path = o.get("persistPath") or None
        self._load()

    def set(self, name, value, opts=None):
        o = opts or {}
        if "ttlSec" in o and o["ttlSec"] is not None:
            expires = time.time() * 1000 + 1000 * float(o["ttlSec"])
        elif "expires" in o and o["expires"] is not None:
            expires = float(o["expires"])
        else:
            expires = None
        self.cookies[str(name)] = {
            "name": str(name),
            "value": "" if value is None else str(value),
            "domain": o.get("domain") or self.domain,
            "path": o.get("path") or "/",
            "expires": expires,
            "secure": o.get("secure", True) is not False,
        }
        self._save()

    def absorb_set_cookie(self, header_value):
        if not header_value:
            return
        parts = str(header_value).split(";")
        first = parts[0] or ""
        eq = first.find("=")
        if eq <= 0:
            return
        name, value = first[:eq].strip(), first[eq + 1:].strip()
        ttl = expires = None
        domain, path = self.domain, "/"
        for seg in parts[1:]:
            seg = seg.strip()
            k = seg.lower()
            if k.startswith("max-age="):
                ttl = float(seg[8:])
            elif k.startswith("expires="):
                try:
                    from email.utils import parsedate_to_datetime
                    expires = parsedate_to_datetime(seg[8:]).timestamp() * 1000
                except Exception:
                    pass
            elif k.startswith("domain="):
                domain = seg[7:].strip()
            elif k.startswith("path="):
                path = seg[5:].strip()
        self.set(name, value, {"ttlSec": ttl, "expires": expires, "domain": domain, "path": path})

    def absorb_sdtoken(self, header_value):
        if not header_value or not isinstance(header_value, str):
            return False
        t = header_value.split(";")
        op = t[0] if len(t) > 0 else ""
        ttl = t[1] if len(t) > 1 else ""
        token = t[2] if len(t) > 2 else ""
        if op == "set" and re.fullmatch(r"-?(?:[1-9]\d*|0)?", ttl or "") and ttl != "":
            self.set("sdtoken", token, {"ttlSec": float(ttl), "domain": self.domain})
            return True
        if op == "del":
            self.set("sdtoken", "", {"ttlSec": 0, "domain": self.domain})
            return True
        return False

    def absorb_response(self, headers):
        if not headers:
            return
        sc = headers.get("Set-Cookie") or headers.get("set-cookie")
        if isinstance(sc, str):
            self.absorb_set_cookie(sc)
        elif isinstance(sc, (list, tuple)):
            for v in sc:
                self.absorb_set_cookie(v)
        sd = headers.get("x-rp-sdtoken") or headers.get("X-Rp-Sdtoken")
        if sd:
            self.absorb_sdtoken(sd[0] if isinstance(sd, (list, tuple)) else sd)

    def header(self):
        now = time.time() * 1000
        pairs = []
        for c in self.cookies.values():
            if c["expires"] is not None and c["expires"] <= now:
                continue
            if c["value"] == "":
                continue
            pairs.append("{}={}".format(c["name"], c["value"]))
        return "; ".join(pairs)

    def get(self, name):
        c = self.cookies.get(name)
        if not c:
            return None
        if c["expires"] is not None and c["expires"] <= time.time() * 1000:
            return None
        return c["value"]

    def size(self):
        return len(self.cookies)

    def _load(self):
        if not self.persist_path or not os.path.exists(self.persist_path):
            return
        try:
            with open(self.persist_path, "r", encoding="utf-8") as f:
                j = json.load(f)
            for c in (j.get("cookies") or []):
                self.cookies[c["name"]] = c
        except Exception:
            pass

    def _save(self):
        if not self.persist_path:
            return
        try:
            os.makedirs(os.path.dirname(self.persist_path), exist_ok=True)
            with open(self.persist_path, "w", encoding="utf-8") as f:
                json.dump({"cookies": list(self.cookies.values())}, f, ensure_ascii=False, indent=2)
        except Exception:
            pass
