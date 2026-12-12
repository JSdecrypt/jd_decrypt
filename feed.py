# -*- coding: utf-8 -*-
"""feed.py — pc_home_feed 业务封装（确保 fp/tk/env 同源一致，对齐 pure_node/feed.js）。"""
import json
import sys
import time

from .config import SAMPLE, USER_AGENT, generate_uuid
from .client import JdGatewayClient
from .h5st_fp import random_fp
from .h5st_env import build_env, build_runtime_profile, decode_env
from .token import get_token, cache_status


def make_logger(quiet):
    return lambda msg: (None if quiet else sys.stderr.write(str(msg) + "\n"))


def normalize_products(j):
    if not j:
        return []
    cands = []
    if isinstance(j, dict):
        d = j.get("data")
        if isinstance(d, dict):
            if isinstance(d.get("feeds"), list):
                cands.extend(d["feeds"])
            if isinstance(d.get("list"), list):
                cands.extend(d["list"])
        if isinstance(j.get("feeds"), list):
            cands.extend(j["feeds"])
        if isinstance(d, list):
            cands.extend(d)
    elif isinstance(j, list):
        cands.extend(j)
    out = []
    for it in cands:
        if not isinstance(it, dict):
            continue
        sku = it.get("skuId") or it.get("sku") or it.get("id") or it.get("wareId")
        title = it.get("title") or it.get("name") or it.get("skuName") or it.get("wname") or ""
        price = it.get("price") or it.get("jdPrice") or it.get("p") or \
            ((it.get("priceInfo") or {}).get("price")) or ""
        image = it.get("image") or it.get("img") or it.get("imageUrl") or it.get("pic") or it.get("imgUrl") or ""
        if sku or title:
            out.append({"skuId": str(sku or ""), "title": str(title),
                        "price": str(price), "image": str(image)})
    return out


async def query_feed(options=None):
    o = options or {}
    quiet = bool(o.get("quiet"))
    log = make_logger(quiet)
    page = o.get("page") or 1
    log("[step:1/init] pc_home_feed 查询初始化 page={}".format(page))
    client = o.get("client") or JdGatewayClient({
        "maxRequestsPerRun": o.get("maxRequests", 2),
        "userAgent": o.get("userAgent") or USER_AGENT,
    })

    body_obj = dict(json.loads(SAMPLE["query"]["body"]))
    body_obj["page"] = page
    body = json.dumps(body_obj)
    t = str(o.get("t") or int(time.time() * 1000))
    uuid = o.get("uuid") or generate_uuid()
    log("[step:2/rate-limit] 请求受限于 concurrency=1, >=3000ms 间隔")

    env_profile = o.get("envProfile") or build_runtime_profile({
        "uuid": uuid, "bu13": o.get("bu13") or "AH,F4", "ccn": o.get("ccn"),
    })
    cookies = env_profile.get("__cookies") if isinstance(env_profile, dict) else None
    if cookies and not o.get("noGuestCookies"):
        for k, v in cookies.items():
            client.jar.set(k, v, {"ttlSec": 86400, "domain": ".jd.com"})

    fp = o.get("fp") or random_fp(16)
    token_info = {"token": "", "fp": "", "algo": "", "cached": False, "source": "builtin"}
    try:
        if o.get("refreshToken"):
            env_for_algo = build_env(env_profile, {"now_ms": int(t), "fp": fp})
            log("[step:3/token-cache] 刷新远端 tk（request_algo，1 次）fp=" + fp)
            token_info = await get_token({
                "limiter": client.limiter, "appId": "b5216", "fp": fp,
                "env": env_for_algo, "cookie": client.jar.header(), "forceRefresh": True,
            })
            token_info["source"] = "request_algo"
        else:
            st = cache_status()
            if st["present"]:
                token_info = await get_token({"limiter": client.limiter})
                token_info["source"] = "cache"
                if token_info.get("fp"):
                    fp = token_info["fp"]
                log("[step:3/token-cache] 缓存命中 fp=" + str(fp)[:16])
            else:
                log("[step:3/token-cache] 缓存未命中（用内置样本）")
    except Exception as e:
        log("[step:3/token-cache] request_algo 失败: {}（回退内置样本）".format(e))

    env_str = build_env(env_profile, {"now_ms": int(t), "fp": fp})
    log("[step:3/token-cache] uuid={} tokenSource={} cookies={} sdtoken={}".format(
        str(uuid)[:30], token_info["source"], client.jar.size(),
        "present" if client.jar.get("sdtoken") else "absent"))

    signer = o.get("signer")
    if signer is None or not callable(getattr(signer, "sign", None)):
        raise RuntimeError("feed.query_feed 需要 signer.sign(params)")
    log("[step:4/h5st-sign] 纯算生成 h5st 5.3")
    env_obj = decode_env(env_str)
    signed = signer.sign({
        "appid": "www-jd-com", "body": body, "client": "pc", "clientVersion": "1.0.0",
        "functionId": "pc_home_feed", "t": t, "uuid": uuid, "fp": fp,
        "token": token_info.get("token") or None,
        "algo": token_info.get("algo") or None,
        "envProfile": env_obj or None,
        "envRandom": env_obj.get("random") if env_obj else None,
        "envT": env_obj.get("t") if env_obj else None,
    })
    h5st = signed.get("h5st") or ";".join(signed.get("segments", []))
    if not h5st:
        raise RuntimeError("签名器未返回 h5st")

    log("[step:5/request] GET api.m.jd.com (Origin/Referer 已注入)")
    res = client.get_feed(body, t, h5st, uuid)
    log("[step:6/response] status={} code={}".format(
        res["status"], (res.get("json") or {}).get("code")))
    products = normalize_products(res.get("json"))
    ok = res["status"] == 200 and isinstance(res.get("json"), dict) and \
        str(res["json"].get("code")) == "0"
    diagnostics = None
    if not ok:
        log("[step:6/diagnose] 非成功响应，完整诊断如下")
        log("  HTTP status: " + str(res["status"]))
        log("  response headers: " + json.dumps(res["headers"], ensure_ascii=False, indent=2))
        log("  response body: " + str(res["body"])[:2000])
        diagnostics = {
            "status": res["status"], "headers": res["headers"],
            "bodyPreview": str(res["body"])[:2000], "url": res["url"],
            "h5st": h5st[:200], "uuid": uuid,
            "tokenSource": token_info["source"],
            "cookiesSent": client.jar.header(),
            "sdtoken": "present" if client.jar.get("sdtoken") else "absent",
            "runtimeEnv": env_obj,
        }
    return {
        "ok": ok, "status": res["status"],
        "code": (res.get("json") or {}).get("code") if isinstance(res.get("json"), dict) else None,
        "message": (res.get("json") or {}).get("message", "") if isinstance(res.get("json"), dict) else "",
        "productCount": len(products), "products": products,
        "requestsUsed": client.status()["used"], "limiterStatus": client.status(),
        "diagnostics": diagnostics,
    }
