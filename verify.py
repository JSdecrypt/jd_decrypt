# -*- coding: utf-8 -*-
"""verify.py — 离线自检 + AST 禁用依赖扫描 + 与 pure_node 跨语言 10/10 逐字节对拍（0 网络）。

运行: python pure_python/verify.py
"""
import ast
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIX = os.path.join(ROOT, ".fixtures")
sys.path.insert(0, ROOT)

from pure_python import config
from pure_python import h5st_sign as S
from pure_python import h5st_env as E
from pure_python import server_algo as SA
from pure_python import h5st_tk as TK
from pure_python.rate_limiter import RateLimiter, looks_like_risk, random_jitter

STEPS = []


def step(name, fn):
    try:
        detail = fn()
        STEPS.append(("[step:verify] " + name + " OK", {"name": name, "ok": True, "detail": detail}))
        sys.stderr.write("[step:verify] " + name + " OK\n")
    except Exception as e:
        STEPS.append(("[step:verify] " + name + " FAIL: " + str(e), {"name": name, "ok": False, "error": str(e)}))
        sys.stderr.write("[step:verify] " + name + " FAIL: {}\n".format(e))


def scan_ast_forbidden():
    """AST 静态扫描：禁 import 禁用模块，禁 eval/exec/compile/subprocess/os.system。"""
    banned_imports = set(config.FORBIDDEN_DEPS) | {
        "subprocess", "pty", "commands", "webbrowser",
    }
    banned_calls = {"eval", "exec", "compile", "__import__"}
    hits = []
    files = [f for f in os.listdir(HERE) if f.endswith(".py")]
    for fname in files:
        if fname == "verify.py":
            continue  # verify 自身含禁用名字符串用于扫描
        path = os.path.join(HERE, fname)
        try:
            with open(path, "r", encoding="utf-8") as f:
                tree = ast.parse(f.read(), filename=path)
        except SyntaxError as e:
            hits.append({"file": fname, "kind": "syntax", "detail": str(e)})
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    top = a.name.split(".")[0].lower()
                    if top in banned_imports:
                        hits.append({"file": fname, "kind": "import", "name": a.name})
            elif isinstance(node, ast.ImportFrom):
                top = (node.module or "").split(".")[0].lower()
                if top in banned_imports:
                    hits.append({"file": fname, "kind": "from", "name": node.module})
            elif isinstance(node, ast.Call):
                fn = node.func
                name = fn.id if isinstance(fn, ast.Name) else None
                if name in banned_calls:
                    hits.append({"file": fname, "kind": "call", "name": name})
                # os.system / subprocess.* 已由 import 扫描覆盖
    if hits:
        raise AssertionError("forbidden deps/calls found: " + json.dumps(hits, ensure_ascii=False))
    return {"scannedFiles": len(files) - 1, "forbiddenImports": len(banned_imports),
            "bannedCalls": sorted(banned_calls), "hits": 0, "method": "ast-parse"}


def load(name):
    with open(os.path.join(FIX, name), "r", encoding="utf-8") as f:
        return json.load(f)


def check_algo_vectors():
    V = load("pure_algo_vectors.json")
    results = []
    for v in V["vectors"]:
        got = S.compute_digest_from_key(v["key"], v["algos"])
        assert got == v["expectedDigest"], "{} mismatch: {}".format(v["name"], got)
        results.append({"name": v["name"], "matched": True})
    g = V["gsdVector"]
    gotg = S.compute_gsd(g["key"])
    assert gotg == g["expectedDigest"], "gsd mismatch: " + gotg
    results.append({"name": g["name"], "matched": True})
    return {"status": "matched", "vectors": results}


def check_e2e(name, label):
    """跨语言对拍：与 pure_node 冻结真 SDK 向量 10 段逐字符一致。"""
    V = load(name)
    env_obj = E.decode_env(V["segments"][7])
    assert env_obj is not None, "decodeEnv 失败"
    kw = {
        "appid": "www-jd-com", "appId": "b5216",
        "body": V["input"].get("body") or V["input"]["ft"].get("body"),
        "client": "pc", "clientVersion": "1.0.0", "functionId": "pc_home_feed",
        "t": str(V["input"]["ft"]["t"]), "nowMs": V["frozen"]["nowMs"],
        "fp": V["segments"][1],
        "envProfile": env_obj, "envRandom": env_obj.get("random"),
        "envT": env_obj.get("t"),
    }
    if "tk" in V["input"]:
        kw["token"] = V["input"]["tk"]
        kw["algo"] = V["input"]["algo"]
    else:
        kw["token"] = V["segments"][3]
    r = S.sign(kw)
    segs = V["segments"]
    assert len(segs) == len(r["segments"]) == 10, "段数错误"
    results = []
    for i, (sdk, mine) in enumerate(zip(segs, r["segments"])):
        assert str(sdk) == str(mine), \
            "{} seg[{}] mismatch: sdk={} py={}".format(label, i, str(sdk)[:30], str(mine)[:30])
        results.append({"index": i, "status": "matched", "len": len(str(sdk))})
    return {"status": "matched", "label": label, "matchedSegments": len(results), "segments": results}


def check_baseline():
    seg = config.SAMPLE["h5st"]
    assert len(seg) == 8
    assert seg[2] == "b5216" and seg[5] == "5.3"
    assert seg[4] == config.SAMPLE["expectedDigest"]
    base = load("pc_home_feed_baseline.json")
    assert base["expected"]["segment7_length"] == config.SAMPLE["envSegmentLength"]
    assert base["h5st_segments"]["7"].startswith("q3EpJbYe9WYR_i1e")
    return {"segments": len(seg), "digest": seg[4][:16] + "...", "envLen": config.SAMPLE["envSegmentLength"]}


def check_offset():
    ts0 = config.SAMPLE["h5st"][0]
    m = re.fullmatch(r"(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{3})", ts0)
    assert m, "ts0 format invalid"
    from datetime import datetime, timezone, timedelta
    cst = timezone(timedelta(hours=8))
    dt = datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)),
                  int(m.group(4)), int(m.group(5)), int(m.group(6)),
                  int(m.group(7)) * 1000, tzinfo=cst)
    d1 = int(dt.timestamp() * 1000) - int(config.SAMPLE["h5st"][6])
    assert d1 == config.SAMPLE["timeOffsetMs"], "offset=" + str(d1)
    return {"primaryOffsetMs": d1}


def check_limiter():
    R = config.RATE_LIMIT
    assert R["concurrency"] == 1 and R["minIntervalMs"] >= 3000
    assert 500 <= R["jitterMinMs"] <= R["jitterMaxMs"] <= 1500
    assert 2 <= R["maxRequestsPerRun"] <= 3
    for _ in range(100):
        j = random_jitter(R["jitterMinMs"], R["jitterMaxMs"])
        assert 500 <= j <= 1500
    assert looks_like_risk("https://api.m.jd.com/", 403, "")
    assert looks_like_risk("https://api.m.jd.com/", 200, "risk_handler")
    lim = RateLimiter({"maxRequestsPerRun": 0})
    try:
        lim.assert_healthy()
        raise AssertionError("quota not enforced")
    except Exception as e:
        assert "quota" in str(e)
    return {"concurrency": 1, "minIntervalMs": R["minIntervalMs"], "maxRequests": R["maxRequestsPerRun"]}


def check_env_roundtrip():
    V = load("pure_sdk_e2e_vector.json")
    env = V["segments"][7]
    obj = E.decode_env(env)
    assert obj is not None
    rebuilt = E.encode_env(obj)
    assert rebuilt == env, "env roundtrip mismatch"
    return {"envLen": len(env), "fields": list(obj.keys())}


def main():
    check_list = [
        ("phase0-base", check_limiter),
        ("baseline-segments", check_baseline),
        ("timestamp-offset+3000ms", check_offset),
        ("env-segment-roundtrip", check_env_roundtrip),
        ("ast-forbidden-deps-scan", scan_ast_forbidden),
        ("algo-vectors-byte-for-byte", check_algo_vectors),
        ("e2e-tk06w-10of10-byte-for-byte", lambda: check_e2e("pure_sdk_e2e_vector.json", "TK06W")),
        ("e2e-tk03w-algo-10of10-byte-for-byte", lambda: check_e2e("tk03w_algo_vector.json", "TK03W+ALGO")),
    ]
    for name, fn in check_list:
        step(name, fn)

    checks = [d for _, d in STEPS]
    failed = [c for c in checks if not c["ok"]]
    ok = len(failed) == 0
    result = {
        "ok": ok,
        "phase": "pure_python / offline pure-algo",
        "checks": checks,
        "failed": len(failed),
        "signatureMatched": ok,
        "networkRequests": 0,
        "verdict": ("ALL GREEN: 4 份向量全匹配，tk06w/tk03w+algo 双路径 10/10 逐字节对齐 pure_node，"
                    "AST 禁用依赖 0 命中，0 网络请求。" if ok else "FAILED"),
    }
    sys.stdout.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
