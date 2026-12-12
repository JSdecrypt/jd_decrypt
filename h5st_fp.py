# -*- coding: utf-8 -*-
"""h5st 第2段 fp（16位）生成（对齐 pure_node/h5st_fp.js）。"""
import re
import secrets

FP_CHARSET = "abcdefghijklmnopqrstuvwxyz0123456789"


def random_fp(length=16):
    """用 secrets 随机源取 [a-z0-9]（Node 用 crypto.randomBytes % 36）。"""
    return "".join(FP_CHARSET[secrets.randbelow(len(FP_CHARSET))] for _ in range(length))


def validate_fp(fp):
    return isinstance(fp, str) and len(fp) == 16 and re.fullmatch(r"[a-z0-9]{16}", fp) is not None
