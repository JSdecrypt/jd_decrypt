# -*- coding: utf-8 -*-
"""pure_python — 京东 h5st 5.3 纯 Python 算法版（零 JS 引擎 / 零浏览器 / 0 网络对拍）。

统一纯算入口：
    from pure_python import sign, verify_offline
"""
from .h5st_sign import sign, compute_digest_from_key, compute_gsd, build_algos, format_ts
from .h5st_env import build_env, decode_env, encode_env, build_runtime_profile
from .h5st_tk import derive_key, block_map, tampered_hash, atm_hex
from .server_algo import parse_algo, run_algo

# verify 延迟导入，避免循环依赖（verify 会 import 本包其他模块）
def _get_verify():
    from . import verify as _v
    return _v

verify_offline = None  # 由 verify.main() 提供实际入口；延迟加载

__all__ = [
    "sign", "verify_offline", "compute_digest_from_key", "compute_gsd",
    "build_algos", "format_ts", "build_env", "decode_env", "encode_env",
    "build_runtime_profile", "derive_key", "block_map", "tampered_hash",
    "atm_hex", "parse_algo", "run_algo",
]
