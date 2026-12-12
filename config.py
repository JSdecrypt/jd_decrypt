# -*- coding: utf-8 -*-
"""config.py — 常量、Chrome Header、限流与熔断阈值、generate_uuid()（1:1 对齐 pure_node/config.js）。"""
import os
import random as _random
import time as _time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir))
FIXTURES_DIR = os.path.join(ROOT, ".fixtures")
CACHE_DIR = os.path.join(ROOT, ".cache")

ORIGIN = "https://www.jd.com"
REFERER = "https://www.jd.com/"
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

BASE_HEADERS = {
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "zh-CN,zh;q=0.9",
    "Accept-Encoding": "gzip, deflate, br",
    "Cache-Control": "no-cache",
    "Connection": "keep-alive",
    "Origin": ORIGIN,
    "Referer": REFERER,
    "Sec-Ch-Ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
    "Sec-Ch-Ua-Mobile": "?0",
    "Sec-Ch-Ua-Platform": '"Windows"',
    "Sec-Fetch-Dest": "empty",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Site": "same-site",
    "User-Agent": USER_AGENT,
}

RATE_LIMIT = {
    "concurrency": 1,
    "minIntervalMs": 3000,
    "jitterMinMs": 500,
    "jitterMaxMs": 1500,
    "maxRequestsPerRun": 3,
    "requestTimeoutMs": 20000,
    "maxBodyBytes": 4 * 1024 * 1024,
}

CIRCUIT_BREAKER = {
    "tripStatuses": [403, 429],
    "tripUrlFragments": [
        "cfe.m.jd.com/privatedomain/risk_handler/",
        "passport.jd.com",
        "risk_handler",
    ],
    "tripBodyFragments": [
        "risk_handler", "captcha", "cfe.m.jd.com", "passport.jd.com",
        "\u4eba\u673a\u9a8c\u8bc1", "\u8bbf\u95ee\u53d7\u9656",
    ],
}

# 禁止依赖（AST 静态扫描用；字符串拼接避免误命中自身扫描）
FORBIDDEN_DEPS = [
    "play" + "wright", "pupp" + "eteer", "js" + "dom",
    "js2py", "quickjs", "mini_racer", "pyexecjs", "execjs",
    "selenium", "drissionpage",
]

SAMPLE = {
    "name": "pc_home_feed",
    "url": "https://api.m.jd.com/",
    "method": "GET",
    "query": {
        "appid": "www-jd-com",
        "client": "pc",
        "clientVersion": "1.0.0",
        "t": "1796891894045",
        "uuid": "76161171.1796891175739836682401.1796891176.1796891176.1796891176.1",
        "body": '{"page":5,"pagesize":25,"area":"19_1607_0_0","source":"pc-home","kuangjia":1,"notJsonp":true}',
        "functionId": "pc_home_feed",
    },
    "h5st": [
        "20261210163817046", "eep5ieee7bmi5n54", "b5216",
        "tk03wa3161b5e18nniaUFRUzhyNxCR_ZlOzE52OcAv2041I3q-Jl-sHNTlZtqz-3XhutNFqAuG1TSLL-ix1213c0fPCx",
        "befde530b6304f2da9f1198a42e675ff723d38d1abad47b0cf8d5250b2e2c113",
        "5.3", "1796891894046",
        "q3EpJbYe9WYR_i1eGWVSCWoPGWFjLDIj7SFjLrJp-Xoe7bYdznYdzTYd0nojxjpOJrpjh7JjV6XamWHW6ClOfipjxjpe6XETJrpjh7pd5rJdJz1TIipjLDrgJTIeGWVT0XIf6jIf7bYfFiof4nYdKGoe3bVSGWlf5b4fJrJdJrEa-OFTGOEjLrJp-jZf6ToeHmodyXISIOYT3ble5n1fHKYe3XoeHmVS7r4eJipjxj5PKSEQKeFjLrJp-jZf_jpjxjpe2iFjLrJp-jJe9fIg2T0UG6VRFuWeDipjxjJOJrpjh7JjBGlY-CFZd61fWelfJrJdJ31QHyVT5ipjLDrgJj4f9G1WJrJdJTlPJrpjh7ZMLrJp6rJdJXYf2iFjLrpjLDrgJbIa-LXbJrJdJfYf2iFjLrpjLDrg4rJdJnYf2iFjLrpjLDrg0nojxjpf6XETJr",
    ],
    "expectedDigest": "befde530b6304f2da9f1198a42e675ff723d38d1abad47b0cf8d5250b2e2c113",
    "coldStart": {"ts0": "20261210162711092", "ts6": "1796891228092"},
    "timeOffsetMs": 3000,
    "envSegmentLength": 450,
}

# 内置 tk06w 样本（离线纯算，0 网络）
BUILTIN_TK06W = "tk06w90637db141lfJ-6VVaef4iHpjre5joPxiVTCCVe7CUe5HENrrbrJt2UPDNe_K1OFGEW8eIOyOIS7fFTJGYf6XIf"


def generate_uuid(now_ms=None):
    """生成自洽 __jda 风格访客 uuid（与 pure_node/config.js 完全同构）。"""
    now = int(now_ms) if now_ms is not None else int(_time.time() * 1000)

    def seed():
        return _random.randrange(10 ** 16)

    region = 10000000 + _random.randrange(90000000)
    t1 = now
    t2 = now - _random.randrange(86400000)
    t3 = t2
    return ".".join([
        str(region), str(t1) + str(seed())[:6], str(t1), str(t2), str(t3), "1"
    ])
