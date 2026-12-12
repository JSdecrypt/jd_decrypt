# -*- coding: utf-8 -*-
"""token.py — POST cactus.jd.com/request_algo（复用 .cache/h5st_token.json 600s 缓存）。"""
import json
import os
import time

from .config import CACHE_DIR

TOKEN_CACHE_PATH = os.path.join(CACHE_DIR, "h5st_token.json")
DEFAULT_URL = "https://cactus.jd.com/request_algo"
TTL_MS = 10 * 60 * 1000


def read_cache():
    try:
        if not os.path.exists(TOKEN_CACHE_PATH):
            return None
        with open(TOKEN_CACHE_PATH, "r", encoding="utf-8") as f:
            j = json.load(f)
        if j and isinstance(j.get("token"), str) and j["token"]:
            exp = j.get("expiresAt")
            if not exp or time.time() * 1000 < exp:
                return j
    except Exception:
        pass
    return None


def write_cache(obj):
    try:
        os.makedirs(CACHE_DIR, exist_ok=True)
        with open(TOKEN_CACHE_PATH, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


async def get_token(opts=None):
    """返回 {token, algo, fp, ts, cached}。经 limiter，禁止直连。"""
    o = opts or {}
    cached = None if o.get("forceRefresh") else read_cache()
    if cached:
        return {
            "token": cached["token"], "algo": cached.get("algo", ""),
            "fp": cached.get("fp", ""), "ts": cached.get("ts", 0), "cached": True,
        }
    limiter = o.get("limiter")
    if limiter is None:
        raise RuntimeError("token.get_token 需要 limiter（禁止直连）")

    payload = {
        "version": "5.3", "fp": o.get("fp") or "", "appId": o.get("appId") or "b5216",
        "timestamp": int(time.time() * 1000), "platform": "web",
        "expandParams": o.get("env") or "", "fv": "", "localTk": o.get("localTk") or "",
    }
    headers = {
        "Content-Type": "application/json", "Accept": "application/json",
        "Origin": "https://www.jd.com", "Referer": "https://www.jd.com/",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "Sec-Ch-Ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
        "Sec-Ch-Ua-Mobile": "?0", "Sec-Ch-Ua-Platform": '"Windows"',
        "Accept-Language": "zh-CN,zh;q=0.9", "Accept-Encoding": "gzip, deflate, br",
    }
    if o.get("cookie"):
        headers["Cookie"] = o["cookie"]
    res = limiter.request(
        method="POST", url=o.get("url") or DEFAULT_URL,
        headers=headers, body=json.dumps(payload))
    j = res.get("json")
    if not j:
        try:
            j = json.loads(res["body"])
        except Exception:
            j = None
    result = (j or {}).get("data", {}).get("result") if isinstance(j, dict) else None
    if not result or not result.get("tk"):
        raise RuntimeError("request_algo 未返回 tk: status={} body={}".format(
            res["status"], str(res["body"])[:400]))
    rec = {
        "token": result["tk"], "algo": result.get("algo", ""),
        "fp": result.get("fp") or o.get("fp") or "",
        "ts": ((j.get("data") or {}).get("ts") if isinstance(j, dict) else None) or int(time.time() * 1000),
        "expiresAt": int(time.time() * 1000) + TTL_MS,
    }
    write_cache(rec)
    return {
        "token": rec["token"], "algo": rec["algo"], "fp": rec["fp"],
        "ts": rec["ts"], "cached": False,
    }


def cache_status():
    c = read_cache()
    return ({"present": True, "expiresAt": c["expiresAt"],
             "ttlMs": c["expiresAt"] - time.time() * 1000} if c else {"present": False})
