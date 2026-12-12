# -*- coding: utf-8 -*-
"""h5st_tk.py — block_map / tampered_hash / atm_hex / _$gdk key 派生（对齐 pure_node/h5st_tk.js）。"""
import hashlib

ALPHA = "RQPONMLKJIHGFEDCBA-_9876543210zyxwvutsrqponmlkjihgfedcbaZYXWVUTS"
GDK_SALT = "_M<vJy"
HASH_TAIL = "0P*+&0"

FIXTURES_TK_PREFIX = "tk03w"


def block_map(s):
    """bs=len//11；前10块 [b*bs:(b+1)*bs]，第11块 [10*bs:]；ALPHA[(9*sum(ord))%64]。"""
    s = str(s)
    n = len(s)
    bs = n // 11
    out = []
    for b in range(11):
        start = b * bs
        block = s[start:] if b == 10 else s[start:start + bs]
        total = sum(ord(ch) for ch in block)
        out.append(ALPHA[(9 * total) % 64])
    return "".join(out)


def tampered_hash(alg, input_str):
    """SDK _seData 篡改哈希：h'(x)=std_h(x + blockMap(x) + '0P*+&0')。"""
    s = str(input_str)
    data = s + block_map(s) + HASH_TAIL
    h = hashlib.sha256(data.encode("utf-8")) if alg.lower() == "sha256" \
        else hashlib.md5(data.encode("utf-8"))
    return h.hexdigest()


def atm_hex(hash_hex):
    """_$atm 混淆：hex(reverse(hash[:6]) + hash[6:])（前6字节反转）。"""
    b = bytes.fromhex(hash_hex)
    return (b[:6][::-1] + b[6:]).hex()


def derive_key(token, fp, ts0, app_id):
    """_$gdk key 派生（64hex）：ts 补 '47'，md5 tampered + atmHex 后双拼。"""
    ts = str(ts0)
    if not ts.endswith("47"):
        ts += "47"
    concat = str(token) + str(fp) + ts + str(app_id) + GDK_SALT
    h = atm_hex(tampered_hash("md5", concat))  # 32hex
    return h + h                                # 64hex（真 SDK 双拼）


def derive_key_from_segments(segs):
    return derive_key(segs[3], segs[1], segs[0], segs[2])


def decode_tk03w(token):
    return {
        "status": "cannot-decode",
        "reason": "Malformed UTF-8 data",
        "evidence": 'decodeURIComponent("%10%94W%99%A5%F8+%97%BA") -> URI malformed; _$gdk ATM calls=0',
        "tokenPrefix": str(token or "")[:8],
        "canDeriveBaselineKey": False,
    }


# ===== tk payload 解析（保留旧能力） =====
def b64url_to_buffer(s):
    import base64
    h = str(s or "").replace("-", "+").replace("_", "/")
    while len(h) % 4:
        h += "="
    return base64.b64decode(h)


def decrypt_data(s):
    if not s or not isinstance(s, str):
        return ""
    try:
        latin1 = b64url_to_buffer(s).decode("latin-1")
        try:
            return latin1.encode("latin-1").decode("utf-8")
        except Exception:
            return latin1
    except Exception:
        return ""


def xor_encrypt(p, h):
    if not h:
        return {"xorEncrypted": "", "totalTime": 0}
    out = "".join(chr(ord(p[i]) ^ ord(h[i % len(h)])) for i in range(len(p)))
    return {"xorEncrypted": out, "totalTime": 0}


DEFAULT_STATUS = {
    "q": "",
    "etid": "1,2,3,4,5,6,7,8,9,A,B,C,D,E,F,G",
    "encrypt_id": "1,3,*,1",
}
