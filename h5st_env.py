# -*- coding: utf-8 -*-
"""h5st_env.py — 第7段环境串 _$clt 100% 纯算还原（对齐 pure_node/h5st_env.js）。

编码链：
  plain = JSON.stringify(obj, null, 2)      -> Python json.dumps(obj, indent=2, ensure_ascii=False) + JS 对齐
  r     = reverse(plain bytes)
  body  = r 按 3 字节分块，每块内部反转
  f     = padLen 重复 padLen 次 + body
  mid   = custom_base64(f, MAP1)
  env   = mid 按 4 字符分块，每块内部反转
"""
import json
import hashlib
import re
import random as _random

MAP1 = "rqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA-_9876543210zyxwvuts"
STD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
ALPHA = "RQPONMLKJIHGFEDCBA-_9876543210zyxwvutsrqponmlkjihgfedcbaZYXWVUTS"

DEFAULT_PROFILE = {
    "sua": "Windows NT 10.0; Win64; x64",
    "pp": {},
    "extend": {"bu6": -1, "bu8": 0, "bu1": "0.1.4", "bu10": 17, "bu11": 5, "bu15": 1},
    "pf": "Win32",
    "random": None,
    "v": "h5_file_v5.3.6",
    "bu4": "-1",
    "webglFp": "",
    "ccn": 8,
    "bu14": "",
    "t": None,
    "fp": "",
}


def custom_base64(buf, alpha=None):
    """自定义 64 字符表 base64（无填充）。buf: bytes。"""
    m = alpha or MAP1
    out = []
    n = len(buf)
    i = 0
    while i < n:
        b0 = buf[i]
        b1 = buf[i + 1] if i + 1 < n else None
        b2 = buf[i + 2] if i + 2 < n else None
        out.append(m[b0 >> 2])
        out.append(m[((b0 & 3) << 4) | ((b1 if b1 is not None else 0) >> 4)])
        if b1 is None:
            break
        out.append(m[((b1 & 15) << 2) | ((b2 if b2 is not None else 0) >> 6)])
        if b2 is None:
            break
        out.append(m[b2 & 63])
        i += 3
    return "".join(out)


def chunk_reverse(s, n):
    return "".join(s[i:i + n][::-1] for i in range(0, len(s), n))


def random_token12(rand=None):
    ch = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
    r = rand if rand is not None else _random.random
    return "".join(ch[int(r() * len(ch))] for _ in range(12))


def _hex32(seed):
    return hashlib.md5(str(seed).encode("utf-8")).hexdigest()


def build_env_object(profile, opts):
    """构造环境明文对象（严格按真 SDK 字段顺序）。opts: {now_ms, fp, random, rand, t}。"""
    o = opts or {}
    p = dict(DEFAULT_PROFILE)
    if profile:
        p.update(profile)
    now_ms = o.get("now_ms") or o.get("nowMs")
    import time
    t = p.get("t")
    if t is None:
        t = int(now_ms) if now_ms is not None else int(time.time() * 1000)
    else:
        t = int(t)
    rnd = p.get("random")
    random_val = str(rnd) if rnd is not None else random_token12(o.get("rand"))
    fp = str(p.get("fp") or o.get("fp") or "")
    ext_src = p.get("extend") or {}
    ext = {
        "bu6": ext_src.get("bu6"), "bu8": ext_src.get("bu8"),
        "bu1": ext_src.get("bu1"), "bu10": ext_src.get("bu10"),
        "bu11": ext_src.get("bu11"), "bu15": ext_src.get("bu15"),
    }
    if ext_src.get("bu13") is not None:
        ext["bu13"] = ext_src["bu13"]
    # 字段插入顺序必须与 JS 完全一致
    return {
        "sua": p.get("sua"),
        "pp": p.get("pp"),
        "extend": ext,
        "pf": p.get("pf"),
        "random": random_val,
        "v": p.get("v"),
        "bu4": p.get("bu4"),
        "webglFp": p.get("webglFp"),
        "ccn": p.get("ccn"),
        "bu14": p.get("bu14"),
        "t": t,
        "fp": fp,
    }


def build_runtime_profile(opts=None):
    """方案2：运行时注入完整桌面 Chrome 指纹 profile（不改 DEFAULT_PROFILE）。"""
    o = opts or {}
    uuid = str(o.get("uuid") or "")
    parts = uuid.split(".")
    jdb = parts[0] if parts else ""
    webgl = o.get("webglFp") or _hex32("webgl|" + uuid)
    ext = dict(DEFAULT_PROFILE["extend"])
    ext["bu11"] = 3
    if o.get("bu13"):
        ext["bu13"] = str(o["bu13"])
    return {
        "pp": {"p1": "pwdt_id=" + jdb, "p2": "pin=" + jdb, "p3": "pt_pin=" + jdb},
        "webglFp": webgl,
        "bu14": "",
        "ccn": int(o["ccn"]) if o.get("ccn") is not None else 28,
        "extend": ext,
        "__cookies": {
            "__jda": uuid, "__jdb": jdb,
            "__jdc": parts[2] if len(parts) > 2 else "",
            "__jdv": parts[2] if len(parts) > 2 else "",
            "pwdt_id": jdb, "pin": jdb, "pt_pin": jdb,
            "shshshfp": _hex32("shshshfp|" + uuid),
            "shshshfpa": _hex32("shshshfpa|" + uuid),
            "shshshfpb": _hex32("shshshfpb|" + uuid),
        },
    }


def _js_json_stringify_2(obj):
    """对齐 JS JSON.stringify(obj, null, 2)：json.dumps(indent=2) 默认行为一致（无尾换行）。"""
    return json.dumps(obj, indent=2, ensure_ascii=False)


def encode_env(obj):
    """_$clt 真实编码。"""
    plain = _js_json_stringify_2(obj).encode("utf-8")
    r = plain[::-1]
    chunks = []
    for i in range(0, len(r), 3):
        chunks.append(r[i:i + 3][::-1])
    body = b"".join(chunks)
    pad_len = 3 if len(plain) % 3 == 0 else 3 - (len(plain) % 3)
    f = bytes([pad_len]) * pad_len + body
    mid = custom_base64(f, MAP1)
    return chunk_reverse(mid, 4)


def build_env(profile=None, opts=None):
    return encode_env(build_env_object(profile, opts or {}))


def decode_env(env):
    """解码 env（逆运算，自动识别 padLen）。"""
    mid = chunk_reverse(str(env), 4)
    idx = {c: i for i, c in enumerate(MAP1)}
    buf = 0
    bits = 0
    out = bytearray()
    for ch in mid:
        v = idx.get(ch)
        if v is None:
            continue
        buf = (buf << 6) | v
        bits += 6
        if bits >= 8:
            bits -= 8
            out.append((buf >> bits) & 0xFF)
    f = bytes(out)
    pad_len = 0
    for k in (1, 2, 3):
        if len(f) > k and all(b == k for b in f[:k]):
            pad_len = k
            break
    if pad_len == 0:
        return None
    body = f[pad_len:]
    chunks = []
    for i in range(0, len(body), 3):
        chunks.append(body[i:i + 3][::-1])
    r = b"".join(chunks)
    plain = r[::-1]
    try:
        return json.loads(plain.decode("utf-8"))
    except Exception:
        return None


def safe_base64_encode(data):
    import base64
    return base64.b64encode(bytes(data)).decode("ascii").replace("+", "-").replace("/", "_").rstrip("=")


def safe_base64_decode(s):
    import base64
    x = str(s).replace("-", "+").replace("_", "/")
    while len(x) % 4:
        x += "="
    return base64.b64decode(x)


def get_crc_code(s):
    h = 0
    for ch in str(s):
        h = (h * 31 + ord(ch)) & 0xFFFFFFFF
    code = ""
    n = h
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    if n == 0:
        code = "0"
    while n:
        code = digits[n % 36] + code
        n //= 36
    return code if len(code) >= 7 else ("0000000" + code)[-7:]


def env_block_map(s):
    n = len(s)
    bs = n // 11
    out = []
    for b in range(11):
        start = b * bs
        block = s[start:] if b == 10 else s[start:start + bs]
        out.append(ALPHA[(9 * sum(ord(c) for c in block)) % 64])
    return "".join(out)


def is_env_segment(s):
    return isinstance(s, str) and len(s) >= 300 and re.fullmatch(r"[0-9A-Za-z_-]+", s) is not None


BASELINE_ENV_REPRODUCIBLE = True
