# -*- coding: utf-8 -*-
"""h5st_sign.py — _$gs / _$gsd / seg10 / 10 段 h5st 5.3 总装（对齐 pure_node/h5st_sign.js）。"""
import hashlib
import hmac
import json
import os
import re
import time
from datetime import datetime, timezone, timedelta

from .config import CACHE_DIR, BUILTIN_TK06W
from .h5st_tk import ALPHA, block_map as _tk_block_map, derive_key, decode_tk03w
from .h5st_env import build_env, MAP1, custom_base64 as _env_c_b64
from .h5st_fp import random_fp

SALT = "0P*+&0"
CST = timezone(timedelta(hours=8))  # Asia/Shanghai UTC+8

GSD_ALGOS = [
    {"key": "appid", "value": "appid"},
    {"key": "functionId", "value": "fnuctionId"},
]

SEGMENT4_STATUS = {
    "implemented": True,
    "method": "VM 反汇编纯算 _$gs（blockMap + HMAC-SHA256 + 字节反转）",
    "matchedBaseline": False,
}


def resolve_cached_token():
    try:
        p = os.path.join(CACHE_DIR, "h5st_token.json")
        if os.path.exists(p):
            with open(p, "r", encoding="utf-8") as f:
                j = json.load(f)
            if j and isinstance(j.get("token"), str) and len(j["token"]) > 5:
                exp = j.get("expiresAt")
                if not exp or time.time() * 1000 < exp:
                    return j["token"]
    except Exception:
        pass
    return BUILTIN_TK06W


def hmac_sha256(key, data):
    """key/data 均为 str，UTF-8 编码（对齐 Node crypto.createHmac 默认 utf8）。"""
    return hmac.new(key.encode("utf-8"), data.encode("utf-8"), hashlib.sha256).digest()


def sha256_hex(s):
    return hashlib.sha256(str(s).encode("utf-8")).hexdigest()


def build_params_str(algos):
    """paramsStr = algos → 'k:v&k:v&...'（数组按顺序；对象按固定字段顺序）。"""
    if isinstance(algos, (list, tuple)):
        return "&".join("{}:{}".format(a["key"], a["value"]) for a in algos)
    order = ["appid", "body", "client", "clientVersion", "functionId", "t"]
    return "&".join("{}:{}".format(k, algos[k]) for k in order)


def block_map(s):
    s = str(s)
    n = len(s)
    bs = n // 11
    out = []
    for b in range(11):
        start = b * bs
        block = s[start:] if b == 10 else s[start:start + bs]
        out.append(ALPHA[(9 * sum(ord(ch) for ch in block)) % 64])
    return "".join(out)


def e_key_map(first15):
    """反转 key[:15]，每字符 v=(7*ord+53)%95；v<32 则 +=95。"""
    out = []
    for ch in str(first15)[::-1]:
        v = (7 * ord(ch) + 53) % 95
        if v < 0:
            v += 95
        if v < 32:
            v += 95
        out.append(chr(v))
    return "".join(out)


def build_hmac_key(key_in, tail_transform=None):
    s = str(key_in)
    head = e_key_map(s[:15])
    tail = tail_transform(s) if callable(tail_transform) else s[15:]
    return head + tail


def compute_digest_from_key(raw_key, algos):
    """纯算第4段：dsign(raw_key, algos) → 64hex。"""
    params_str = build_params_str(algos)
    m1 = block_map(params_str)
    m2 = block_map(params_str + m1[:8])
    data = params_str + m1[:8] + m2 + SALT
    hmac_key = build_hmac_key(raw_key)
    h = list(hmac_sha256(hmac_key, data))
    sig = h[:6][::-1] + h[6:]
    return bytes(sig).hex()


def compute_gsd(key_in):
    return compute_digest_from_key(key_in, GSD_ALGOS)


def build_algos(params):
    body_raw = params.get("body") or ""
    if re.fullmatch(r"[0-9a-fA-F]{64}", str(body_raw)):
        body_hash = str(body_raw)
    else:
        body_hash = sha256_hex(body_raw)
    return [
        {"key": "appid", "value": str(params.get("appid") or params.get("appId") or "")},
        {"key": "body", "value": body_hash},
        {"key": "client", "value": str(params.get("client") or "pc")},
        {"key": "clientVersion", "value": str(params.get("clientVersion") or "1.0.0")},
        {"key": "functionId", "value": str(params.get("functionId") or "")},
        {"key": "t", "value": str(params.get("t") or "")},
    ]


def format_ts(now_ms):
    """ts0 = 17 位 YYYYMMDDHHmmssSSS（强制 UTC+8），ts6 = now_ms 字符串。"""
    d = datetime.fromtimestamp(int(now_ms) / 1000.0, tz=CST)
    p = lambda n: str(n).zfill(2)
    ts0 = (str(d.year) + p(d.month) + p(d.day) + p(d.hour) +
           p(d.minute) + p(d.second) + str(d.microsecond // 1000).zfill(3))
    return {"ts0": ts0, "ts6": str(int(now_ms))}


def custom_base64(bytes_, map_=None):
    return _env_c_b64(bytes_, map_ or MAP1)


def build_seg10(algos):
    stk = ",".join(a["key"] for a in algos)
    body = custom_base64(stk.encode("utf-8"))[::-1]
    return MAP1[1] + body


def sign(params=None):
    p = dict(params or {})
    now_ms = int(p.get("nowMs") or time.time() * 1000)
    ts0_ms = int(p.get("ts0Ms") or (now_ms + 3000))
    auto = format_ts(ts0_ms)
    ts0 = str(p.get("ts0") or auto["ts0"])
    ts6 = str(p.get("ts6") or now_ms)
    t = str(p.get("t") or ts6)
    fp = p.get("fp") if re.fullmatch(r"[a-z0-9]{16}", str(p.get("fp") or "")) else random_fp(16)
    token = str(p.get("token") or resolve_cached_token())
    sign_app_id = str(p.get("appId") or p.get("signAppId") or "b5216")

    tk03w = token.startswith("tk03w")
    tk_diag = decode_tk03w(token) if tk03w else None

    algo = p.get("algo")
    has_server_algo = isinstance(algo, str) and bool(algo)
    if has_server_algo:
        from .server_algo import run_algo
        ts_for_algo = str(p.get("ts0ForAlgo") or (ts0 + "47"))
        r = run_algo(algo, {"tk": token, "fp": fp, "ts": ts_for_algo, "ai": sign_app_id})
        key = r["digest"]
        algos_for_sig = build_algos(dict(p, t=t, appid=p.get("appid") or sign_app_id))
        digest = compute_digest_from_key(key, algos_for_sig)
        gsd = compute_gsd(key)
    else:
        key = derive_key(token, fp, ts0, sign_app_id)
        algos_for_sig = build_algos(dict(p, t=t, appid=p.get("appid") or sign_app_id))
        digest = compute_digest_from_key(key, algos_for_sig)
        gsd = compute_gsd(key)

    algos = build_algos(dict(p, t=t, appid=p.get("appid") or sign_app_id))
    env = build_env(p.get("envProfile"), {
        "now_ms": now_ms, "fp": fp,
        "random": p.get("envRandom"), "rand": p.get("rand"),
        "t": p.get("envT") if p.get("envT") is not None else None,
    })
    seg10 = build_seg10(algos)

    segments10 = [ts0, fp, sign_app_id, token, digest, "5.3", t, env, gsd, seg10]
    segments8 = [ts0, fp, sign_app_id, token, digest, "5.3", t, env]
    segments = segments8 if p.get("segments") == 8 else segments10

    return {
        "h5st": ";".join(segments),
        "segments": segments,
        "key": key, "digest": digest, "gsd": gsd, "env": env,
        "fp": fp, "ts0": ts0, "ts6": ts6,
        "meta": {"tk03w": tk_diag, "pureAlgo": True, "segment4MatchedByKey": True},
    }
