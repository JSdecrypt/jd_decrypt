# -*- coding: utf-8 -*-
"""cli.py — python -m pure_python.cli（sign [--offline|--refresh] / algo / decode-env / verify）。

双流：stderr 过程日志 [step:1/init]~[step:5/h5st]（--quiet 关闭），stdout 纯 JSON。
"""
import asyncio
import json
import sys
import time

from .config import SAMPLE, BUILTIN_TK06W, generate_uuid, CACHE_DIR
from .h5st_fp import random_fp
from .h5st_env import build_env, decode_env, build_runtime_profile
from .h5st_sign import sign
from .token import get_token, read_cache, cache_status
from .rate_limiter import RateLimiter
from . import config


def parse_args(argv):
    args = argv[1:]
    cmd = args[0] if args and not args[0].startswith("-") else "sign"
    opts = {}
    i = 1 if args and args[0] == cmd else 0
    while i < len(args):
        a = args[i]
        if not a.startswith("--"):
            i += 1
            continue
        if "=" in a:
            k, v = a[2:].split("=", 1)
            opts[k] = v
            i += 1
            continue
        k = a[2:]
        if i + 1 < len(args) and not args[i + 1].startswith("--"):
            opts[k] = args[i + 1]
            i += 2
        else:
            opts[k] = True
            i += 1
    return cmd, opts


def make_logger(quiet):
    return lambda step, msg: (None if quiet else sys.stderr.write("[step:{}] {}\n".format(step, msg)))


def print_help():
    sys.stderr.write(
        "用法: python -m pure_python.cli <command> [options]\n\n"
        "命令:\n"
        "  sign           生成并打印完整 10 段 h5st 5.3（--offline 强制 0 网络）\n"
        "  algo           查看或刷新 request_algo 凭证（最多 1 次请求）\n"
        "  decode-env     离线解码第 7 段 _$clt env 密文\n"
        "  verify         运行 10/10 离线对拍（0 网络）\n\n"
        "参数:\n"
        "  --offline / --refresh / --quiet / --fp <id> / --uuid <id>\n"
        "  --appid <id> / --appId <id> / --fid <name> / --page <n>\n"
        "  --body <json> / --env <str> / --bu13 <str> / --ccn <n>\n")


async def resolve_token(opts, fp, env_str, log):
    offline = bool(opts.get("offline"))
    refresh = bool(opts.get("refresh"))
    if offline and not refresh:
        cached = read_cache()
        if cached:
            log("3/token", "命中本地有效缓存（0 网络）fp={} tk={}...".format(
                cached.get("fp"), str(cached.get("token"))[:18]))
            return {"source": "cache", "cached": True, "networkRequests": 0,
                    "fp": cached.get("fp") or fp, "token": cached["token"],
                    "algo": cached.get("algo", ""), "ts": cached.get("ts", 0),
                    "expiresAt": cached.get("expiresAt", 0)}
        log("3/token", "离线模式且无有效缓存，走内置纯算 tk06w 分支（0 网络）")
        return {"source": "builtin-tk06w", "cached": False, "networkRequests": 0,
                "fp": fp, "token": "", "algo": "", "ts": 0, "expiresAt": 0}

    limiter = RateLimiter({"maxRequestsPerRun": 1})
    tok = await get_token({
        "limiter": limiter, "appId": str(opts.get("appId") or "b5216"),
        "fp": fp, "env": env_str, "forceRefresh": refresh,
    })
    used = limiter.get_status()["used"]
    ci = read_cache()
    log("3/token", "来源={} 网络请求={} fp={} tk={}...".format(
        "cache" if tok["cached"] else "request_algo", used,
        tok.get("fp") or fp, str(tok.get("token"))[:18]))
    return {"source": "cache" if tok["cached"] else "request_algo",
            "cached": bool(tok["cached"]), "networkRequests": used,
            "fp": tok.get("fp") or fp, "token": tok["token"], "algo": tok.get("algo", ""),
            "ts": tok.get("ts", 0), "expiresAt": ci.get("expiresAt", 0) if ci else 0}


async def cmd_sign(opts, log):
    appid = str(opts.get("appid") or SAMPLE["query"]["appid"])
    sign_app_id = str(opts.get("appId") or SAMPLE["h5st"][2])
    fid = str(opts.get("fid") or opts.get("functionId") or SAMPLE["query"]["functionId"])
    client = str(opts.get("client") or SAMPLE["query"]["client"])
    cver = str(opts.get("clientVersion") or SAMPLE["query"]["clientVersion"])
    page = int(opts.get("page") or 1)
    body = str(opts.get("body")) if opts.get("body") else json.dumps(
        dict(json.loads(SAMPLE["query"]["body"]), page=page))
    t = int(opts.get("t") or time.time() * 1000)
    uuid = str(opts.get("uuid") or generate_uuid())
    cached = read_cache()
    initial_fp = str(opts.get("fp") or
                     ((cached or {}).get("fp") if cached and not opts.get("refresh") else "") or
                     random_fp(16))
    log("1/init", "mode={} appid={} functionId={} appId={} uuid={}...".format(
        "offline" if opts.get("offline") else "auto", appid, fid, sign_app_id, str(uuid)[:28]))

    profile = build_runtime_profile({"uuid": uuid, "nowMs": t, "bu13": str(opts.get("bu13") or "AH,F4"),
                                     "ccn": int(opts.get("ccn") or 28)})
    env_str = build_env(profile, {"now_ms": t, "fp": initial_fp})
    env_obj = decode_env(env_str)
    log("2/env", "fp={} envLen={} bu13={}".format(
        initial_fp, len(env_str), (env_obj or {}).get("extend", {}).get("bu13", "")))

    tok = await resolve_token(opts, initial_fp, env_str, log)
    final_fp = tok["fp"] or initial_fp
    if final_fp == initial_fp:
        final_env_obj = env_obj
    else:
        profile2 = build_runtime_profile({"uuid": uuid, "nowMs": t, "bu13": str(opts.get("bu13") or "AH,F4"),
                                          "ccn": int(opts.get("ccn") or 28)})
        final_env_obj = decode_env(build_env(profile2, {"now_ms": t, "fp": final_fp}))

    res = sign({
        "appid": appid, "appId": sign_app_id, "body": body, "client": client,
        "clientVersion": cver, "functionId": fid, "t": str(t), "nowMs": t,
        "fp": final_fp, "token": tok["token"] or None, "algo": tok["algo"] or None,
        "envProfile": final_env_obj or None,
        "envRandom": final_env_obj.get("random") if final_env_obj else None,
        "envT": final_env_obj.get("t") if final_env_obj else None,
    })
    log("4/sign", "derivedKey={}... digest={} gsd={}...".format(
        str(res["key"])[:20], res["digest"], str(res["gsd"])[:16]))
    log("5/h5st", "segments={} len={} h5st={}".format(
        len(res["segments"]), len(res["h5st"]), res["h5st"]))

    return {
        "ok": True, "command": "sign", "mode": "offline" if opts.get("offline") else "auto",
        "networkRequests": tok["networkRequests"],
        "query": {"appid": appid, "functionId": fid, "appId": sign_app_id,
                  "client": client, "clientVersion": cver, "t": str(t), "uuid": uuid, "body": body},
        "token": {"source": tok["source"], "cached": tok["cached"], "fp": final_fp,
                  "token": res["segments"][3], "algo": tok["algo"] or None},
        "sign": {"key": res["key"], "digest": res["digest"], "gsd": res["gsd"],
                 "seg10": res["segments"][9] if len(res["segments"]) > 9 else None,
                 "segmentCount": len(res["segments"]), "h5st": res["h5st"],
                 "segments": res["segments"]},
    }


async def cmd_algo(opts, log):
    st = cache_status()
    if not opts.get("refresh") and st["present"]:
        c = read_cache()
        log("1/algo", "命中本地缓存 fp={} ttlMs={}".format(c.get("fp"), st["ttlMs"]))
        return {"ok": True, "command": "algo", "cached": True, "networkRequests": 0,
                "fp": c.get("fp"), "token": c.get("token"), "algo": c.get("algo"),
                "ts": c.get("ts"), "expiresAt": c.get("expiresAt")}
    t = int(time.time() * 1000)
    uuid = generate_uuid()
    fp = str(opts.get("fp") or random_fp(16))
    env = build_env(build_runtime_profile({"uuid": uuid, "nowMs": t, "bu13": "AH,F4", "ccn": 28}),
                    {"now_ms": t, "fp": fp})
    log("1/algo", "请求 request_algo（单次限流，fp={}）".format(fp))
    tok = await resolve_token(dict(opts, offline=False, refresh=True), fp, env, log)
    return {"ok": True, "command": "algo", "cached": tok["cached"],
            "networkRequests": tok["networkRequests"], "fp": tok["fp"],
            "token": tok["token"], "algo": tok["algo"], "ts": tok["ts"],
            "expiresAt": tok["expiresAt"]}


def cmd_decode_env(opts, log):
    env = str(opts.get("env") or "")
    if not env:
        raise RuntimeError("请通过 --env <密文> 传入第 7 段 env 串")
    decoded = decode_env(env)
    log("1/decode-env", "解码成功 fields={}".format(len(decoded)) if decoded else "解码失败")
    return {"ok": bool(decoded), "command": "decode-env", "length": len(env), "decoded": decoded}


def main():
    cmd, opts = parse_args(sys.argv)
    if opts.get("help") or opts.get("h") or cmd == "help":
        print_help()
        return 0
    log = make_logger(bool(opts.get("quiet")))
    if cmd == "verify":
        from . import verify
        return verify.main()
    if cmd == "sign":
        out = asyncio.get_event_loop().run_until_complete(cmd_sign(opts, log))
    elif cmd == "algo":
        out = asyncio.get_event_loop().run_until_complete(cmd_algo(opts, log))
    elif cmd == "decode-env":
        out = cmd_decode_env(opts, log)
    else:
        raise RuntimeError("未知命令: " + cmd + "（支持 sign / algo / decode-env / verify）")
    sys.stdout.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        sys.stderr.write("[step:fatal] {}\n".format(e))
        sys.exit(1)
