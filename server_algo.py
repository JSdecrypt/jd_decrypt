# -*- coding: utf-8 -*-
"""server_algo.py — 静态正则解析 request_algo 返回的 test(...) 源码（严禁 eval/exec）。"""
import re
import hashlib
from .h5st_tk import tampered_hash, atm_hex


def parse_algo(src):
    """解析 algo 源码为 {rd, params, concat_order, hash_algo}（纯正则，无执行）。"""
    s = str(src or "")
    rd_m = re.search(r"var\s+rd\s*=\s*['\"]([^'\"]+)['\"]", s)
    hash_m = re.search(r"algo\.(\w+)\s*\(\s*str\s*\)", s)
    args_m = re.search(r"function\s+\w+\s*\(([^)]*)\)", s)
    order = [m.group(1).strip() for m in re.finditer(r"\.?concat\(([^)]*)\)", s)]
    return {
        "rd": rd_m.group(1) if rd_m else "",
        "params": [x.strip() for x in args_m.group(1).split(",")] if args_m else [],
        "concat_order": [x for x in order if x],
        "hash_algo": hash_m.group(1) if hash_m else "SHA256",
        "raw": s,
    }


def run_algo(src, values, tampered=True, atm=True):
    """依解析结果拼接并哈希得到派生 key（atmHex(tamperedHash(...))，非最终 digest）。"""
    p = parse_algo(src)
    parts = []
    for name in p["concat_order"]:
        if name == "rd":
            parts.append(p["rd"])
        else:
            v = values.get(name, "")
            parts.append("" if v is None else str(v))
    s = "".join(parts)
    if tampered:
        alg = p["hash_algo"].lower().replace("hmacmd5", "md5").replace("hmacsha256", "sha256")
        h = tampered_hash(alg, s)
        return {
            "str": s,
            "digest": atm_hex(h) if atm else h,
            "rawHash": h,
            "mode": "tampered-" + p["hash_algo"] + ("+atm" if atm else ""),
            "parsed": p,
        }
    h = hashlib.md5(s.encode("utf-8")) if p["hash_algo"] == "MD5" \
        else hashlib.sha256(s.encode("utf-8"))
    raw = h.hexdigest()
    return {
        "str": s,
        "digest": atm_hex(raw) if atm else raw,
        "rawHash": raw,
        "mode": "std-" + p["hash_algo"] + ("+atm" if atm else ""),
        "parsed": p,
    }
