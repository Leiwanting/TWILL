#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
"""
TWILL 会话层：补上 nonce 使用历史、密钥零化、密钥轮换三件工程件。

设计
----
Session 持有一个 256-bit 主密钥（bytearray，可零化）+ 96-bit nonce 前缀，
每次 seal 从单调递增计数器取 nonce，绝不复用；计数器用尽前强制拒绝并轮换。
轮换通过 HKDF 从当前主密钥 + 标签派生新纪元密钥，旧密钥立即零化。
aad 强制带 epoch/seq 绑定，防止跨纪元重放。

⚠️ 仍是参考实现：进程内计数器不持久化，崩溃/回滚后 nonce 复用需上层持久化保证。

用法: python twill_session.py   # 自检
"""

import hashlib
import hmac
import twill as d

# nonce 尾 4 字节 = 32 bit，按 8 bit epoch + 24 bit seq 分配
# ⇒ epoch ∈ [0,256)，seq ∈ [0,2^24)；MAX_PER_EPOCH 必须 ≤ 2^24，EPOCH_LIMIT 必须 ≤ 2^8
EPOCH_BITS = 8
SEQ_BITS = 24
MAX_PER_EPOCH = 1 << SEQ_BITS    # v8 用满 24-bit seq 编码位宽 = 2^24 条/纪元
EPOCH_LIMIT = 1 << EPOCH_BITS    # 256，与 8-bit epoch 编码位宽严格一致


def zero(buf):
    """尽力零化可变缓冲区；返回 None"""
    if isinstance(buf, (bytearray, memoryview)):
        buf[:] = b"\x00" * len(buf)
    return None


def hkdf_rotate(master_bytes, label):
    """HKDF-SHA256 派生新纪元密钥，输出 32B 字节串"""
    prk = hmac.new(b"TWILL-128-v1-rotate", master_bytes, hashlib.sha256).digest()
    return hmac.new(prk, label + b"\x01", hashlib.sha256).digest()


class Session:
    def __init__(self, master_bytes, nonce_prefix=None):
        assert len(master_bytes) == 32
        self._key = bytearray(master_bytes)              # 可变，便于零化
        self._prefix = bytearray(nonce_prefix or bytes.fromhex("00112233445566778899AABB"))
        assert len(self._prefix) == d.NONCE_LEN
        self._seq = 0
        self._epoch = 0
        self._seen = set()                                # 发送侧 nonce 使用历史（进程内）
        self._recv_seen = set()                           # 接收侧已接受 nonce（重放检测）

    def _nonce(self):
        if self._seq >= MAX_PER_EPOCH:
            raise RuntimeError("当前纪元 nonce 配额用尽，必须 rotate()")
        if self._epoch >= EPOCH_LIMIT:
            raise RuntimeError("纪元号用尽，必须重新初始化主密钥")
        if self._seq >= (1 << SEQ_BITS):
            raise RuntimeError("seq 超出 24-bit 编码位宽")
        # 位段不重叠 ⇒ OR 即拼接；显式校验防止旧版 XOR 的溢出/截断歧义
        tag = (self._epoch << SEQ_BITS) | self._seq
        n = bytes(self._prefix)[:8] + tag.to_bytes(4, "big")
        if n in self._seen:
            raise RuntimeError("nonce 复用被拦截")
        self._seen.add(n)
        self._seq += 1
        return n

    def seal(self, plaintext, aad=b""):
        """返回 (nonce, sealed)；aad 自动绑定 epoch/seq"""
        n = self._nonce()
        bound = (self._epoch.to_bytes(4, "big") + (self._seq - 1).to_bytes(4, "big")
                 + aad)
        master = int.from_bytes(self._key, "big")
        sealed = d.seal(master, n, plaintext, bound)
        return n, sealed

    def open_(self, nonce, sealed, aad=b"", reject_replay=True):
        """用 nonce 反推 epoch/seq 绑定 aad 并验证；失败抛 ValueError

        reject_replay=True（默认）额外用接收侧历史拒绝同 nonce 重复投递；
        需要允许乱序/重复投递的传输层可显式置 False。
        """
        if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != d.NONCE_LEN:
            raise ValueError("nonce 必须为 12 字节")
        if reject_replay:
            nb = bytes(nonce)
            if nb in self._recv_seen:
                raise ValueError("重放检测：该 nonce 已被接受过")
        tag = int.from_bytes(nonce[8:12], "big")
        epoch = tag >> SEQ_BITS
        seq = tag & ((1 << SEQ_BITS) - 1)
        if epoch != self._epoch:
            raise ValueError(f"nonce 纪元 {epoch} 与当前纪元 {self._epoch} 不符")
        bound = epoch.to_bytes(4, "big") + seq.to_bytes(4, "big") + aad
        master = int.from_bytes(self._key, "big")
        pt = d.open_(master, nonce, sealed, bound)
        if reject_replay:
            self._recv_seen.add(nb)
        return pt

    def rotate(self, label=b""):
        """轮换到下一纪元：派生新密钥、零化旧密钥、重置 seq、清空 nonce 历史"""
        new = hkdf_rotate(bytes(self._key), label + self._epoch.to_bytes(4, "big"))
        zero(self._key)
        self._key[:] = bytearray(new)
        self._epoch += 1
        self._seq = 0
        self._seen.clear()
        self._recv_seen.clear()
        return self._epoch

    def close(self):
        zero(self._key)
        self._seen.clear()
        self._recv_seen.clear()

    @property
    def epoch(self):
        return self._epoch

    @property
    def used(self):
        return self._seq


def self_test():
    print("=" * 72)
    print("TWILL 会话层自检（nonce 历史 / 零化 / 轮换）")
    print("=" * 72)
    master = bytes.fromhex("0123456789ABCDEF" * 4)   # 32 B = 256 bit
    s = Session(master)
    aad = b"ctx"
    ok = True
    for i in range(256):
        pt = f"message-{i}".encode()
        n, sealed = s.seal(pt, aad)
        if s.open_(n, sealed, aad) != pt:
            ok = False; break
    print(f"  256 条 seal/open 往返      : {'OK' if ok else 'FAIL'}")
    print(f"  nonce 使用历史条数         : {len(s._seen)} (与 {s.used} 一致: {len(s._seen)==s.used})")

    # 重放检测：改 aad 应失败
    n, sealed = s.seal(b"replay-test", aad)
    try:
        s.open_(n, sealed, aad + b"x")
        print("  篡改 aad 检测              : FAIL")
    except ValueError:
        print("  篡改 aad 检测              : OK")
    # nonce 唯一性
    ns = [s.seal(b"x")[0] for _ in range(1000)]
    print(f"  1000 个 nonce 全不重复     : {'OK' if len(set(ns))==1000 else 'FAIL'}")

    # 轮换
    old = bytes(s._key)
    e = s.rotate(b"epoch2")
    print(f"  轮换后 epoch               : {e}")
    print(f"  新密钥与旧密钥不同         : {'OK' if bytes(s._key)!=old else 'FAIL'}")
    print(f"  轮换后 seq 归零            : {'OK' if s.used==0 else 'FAIL'}")
    n2, s2 = s.seal(b"after-rotate", aad)
    print(f"  轮换后 seal/open           : {'OK' if s.open_(n2,s2,aad)==b'after-rotate' else 'FAIL'}")
    # 旧纪元密文用新密钥打不开
    try:
        s.open_(n, sealed, aad)
        print("  旧纪元密文被新密钥拒绝     : FAIL")
    except ValueError:
        print("  旧纪元密文被新密钥拒绝     : OK")

    # 配额与零化
    s.close()
    print(f"  close() 后密钥全零          : {'OK' if all(v==0 for v in s._key) else 'FAIL'}")
    s3 = Session(master)
    s3._seq = MAX_PER_EPOCH
    try:
        s3.seal(b"over")
        print("  配额用尽拒绝               : FAIL")
    except RuntimeError:
        print("  配额用尽拒绝               : OK")
    s3.rotate()
    print(f"  配额用尽后 rotate 可恢复    : {'OK' if s3.seal(b'ok')[1] else 'FAIL'}")
    s3.close()
    print("=" * 72)


if __name__ == "__main__":
    self_test()
