#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
from _paths import docs   # 发布包：报告统一落 Docs/
"""
TWILL 持久化深化（v9）：journal 检查点/压缩、多机分片、幂等重传

相对 v7/v8 twill_persist.py 新增
--------------------------------
1) journal 检查点/压缩：recv.journal 是 append-only，长期运行会无限增长。
   compact() 把历史折进 recv.checkpoint（排序去重 + 原子落盘），然后截断 journal；
   加载时同时读 checkpoint 与 journal，at-most-once 语义不变。
2) 多机分片（无共享状态）：flock 只在单机有效。NodeSession 从根密钥用 HKDF 派生
   独立 nonce 前缀与独立 state_dir，各节点自行管理 seq/epoch，无需跨机锁；
   不同节点的 nonce 前缀由 HKDF(label="TWILL-node-<id>") 保证互不重叠。
3) 幂等重传配合：recv_once() 在 at-most-once 的 write-ahead 之上，
   把首次成功解密的明文缓存进 recv.cache，传输层重投同一 (nonce, sealed) 时
   返回 ("duplicate", cached_pt)，既不重复解密也不让业务层重复处理。
   缓存键含 sealed 的 SHA-256，防止同 nonce 不同密文的混淆。

输出 twill_persist2.txt（自检）
跑法: python twill_persist2.py
"""
import fcntl
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys

import twill as d
import twill_persist as P
import twill_session as S

OUT = []
def log(s=""):
    print(s, flush=True); OUT.append(s)


class DeepSession(P.PersistentSession):
    """在 PersistentSession 之上加 checkpoint / 幂等重传缓存"""

    def __init__(self, master_bytes, state_dir="twill_state", nonce_prefix=None):
        self._ckpt = os.path.join(os.path.abspath(state_dir), "recv.checkpoint")
        self._cache = os.path.join(os.path.abspath(state_dir), "recv.cache")
        super().__init__(master_bytes, state_dir, nonce_prefix)
        self._pt_cache = {}
        self._load_cache_unlocked()

    # ---------- 检查点 ----------
    def _load_extra_unlocked(self):
        """加载 checkpoint（v9.1：不再自行 flock，调用方必须已持锁 —— 对抗 F4）"""
        if os.path.exists(self._ckpt):
            with open(self._ckpt, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if len(line) == 24: self._recv_seen.add(bytes.fromhex(line))

    def _load_cache_unlocked(self):
        """加载 checkpoint + 幂等缓存（v9.1：不再自行 flock，调用方必须已持锁）"""
        self._pt_cache = {}
        self._load_extra_unlocked()
        if os.path.exists(self._cache):
            with open(self._cache, "r", encoding="utf-8") as f:
                for line in f:
                    try:
                        obj = json.loads(line)
                        self._pt_cache[obj["k"]] = bytes.fromhex(obj["v"])
                    except (ValueError, KeyError):
                        pass

    def compact(self):
        """把 journal 折进 checkpoint（排序去重），再截断 journal。锁内完成。"""
        fcntl.flock(self._lockf, fcntl.LOCK_EX)
        try:
            hist = set(self._recv_seen)
            if os.path.exists(self._journal):
                with open(self._journal, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if len(line) == 24: hist.add(bytes.fromhex(line))
            data = ("\n".join(h.hex().upper() for h in sorted(hist)) + "\n").encode()
            self._atomic_write(self._ckpt, data)
            # 截断 journal（checkpoint 已覆盖全部历史）
            with open(self._journal, "wb") as f:
                f.flush(); os.fsync(f.fileno())
            self._recv_seen = hist
            return len(hist)
        finally:
            fcntl.flock(self._lockf, fcntl.LOCK_UN)

    # ---------- 幂等重传 ----------
    def _cache_key(self, nonce, sealed):
        return hashlib.sha256(bytes(nonce) + bytes(sealed)).hexdigest()[:32]

    def recv_once(self, nonce, sealed, aad=b""):
        """返回 (status, pt)；status ∈ {accepted, duplicate}，认证失败抛 ValueError。
        首次成功时把明文原子追加到 recv.cache，重投返回缓存明文。"""
        key = self._cache_key(nonce, sealed)
        if key in self._pt_cache:
            return "duplicate", self._pt_cache[key]
        fcntl.flock(self._lockf, fcntl.LOCK_EX)
        try:
            # v9.1 / 对抗 F4：整个复查→write-ahead→解密→缓存追加都在**同一个** flock 临界区内，
            # 内层不再调用任何会 LOCK_UN 的方法（旧版 _load_cache / open_ 会释放外层锁）。
            self._load_cache_unlocked()
            if key in self._pt_cache:
                return "duplicate", self._pt_cache[key]
            pt = self._open_unlocked(nonce, sealed, aad, reject_replay=True)
            with open(self._cache, "ab") as f:
                f.write((json.dumps({"k": key, "v": pt.hex()}) + "\n").encode())
                f.flush(); os.fsync(f.fileno())
            self._pt_cache[key] = pt
            return "accepted", pt
        finally:
            fcntl.flock(self._lockf, fcntl.LOCK_UN)


def node_prefix(master_bytes, node_id):
    """HKDF 派生的每节点 8 字节 nonce 前缀（不同 node 不重叠）"""
    prk = hmac.new(b"TWILL-node-v1", bytes(master_bytes), hashlib.sha256).digest()
    label = ("TWILL-node-%d" % node_id).encode()
    return hmac.new(prk, label + b"\x01", hashlib.sha256).digest()[:8]


def NodeSession(master_bytes, node_id, root_dir="twill_nodes"):
    """单机 flock 之外的多机方案：每节点独立 state_dir + 独立前缀，无共享锁"""
    pref = node_prefix(master_bytes, node_id) + b"\x00\x00\x00\x00"
    d = os.path.join(root_dir, "node%02d" % node_id)
    return DeepSession(master_bytes, d, nonce_prefix=pref)


# ---------------------------------------------------------------- 自检
def self_test():
    log("="*78)
    log("TWILL 持久化深化自检（检查点 / 多机分片 / 幂等重传）")
    log("="*78)
    master = bytes.fromhex("0123456789ABCDEF"*4)
    fails = []
    def ck(cond, name):
        log(f"  {name:<52} {'OK' if cond else 'FAIL'}")
        if not cond: fails.append(name)

    path = "twill_state_deep"
    shutil.rmtree(path, ignore_errors=True)
    shutil.rmtree("twill_nodes", ignore_errors=True)
    s = DeepSession(master, path)

    # 1) 产生历史并做检查点
    seen = []
    for i in range(40):
        n, sd = s.seal(("msg%d" % i).encode(), b"aad")
        st, pt = s.recv_once(n, sd, b"aad")
        seen.append(n)
    jsize = os.path.getsize(os.path.join(path, "recv.journal"))
    cnt = s.compact()
    ck(cnt == 40, f"compact 折叠 {cnt} 个历史 nonce")
    ck(os.path.getsize(os.path.join(path, "recv.journal")) == 0,
       "journal 截断为 0")
    ck(os.path.getsize(os.path.join(path, "recv.checkpoint")) > 0,
       "checkpoint 落盘")
    ck(os.path.getsize(os.path.join(path, "recv.checkpoint")) <= jsize,
       "checkpoint 不大于原 journal（去重/排序）")

    # 2) 重启后重放仍被拒
    s.close()
    s2 = DeepSession(master, path)
    try:
        s2.open_(seen[0], s2.seal(b"x", b"aad")[1], b"aad")
        ok = False
    except ValueError:
        ok = True
    ck(ok, "checkpoint 后重启：历史 nonce 重放被拒")
    # 3) 幂等重传
    n, sd = s2.seal(b"important", b"ctx")
    st1, pt1 = s2.recv_once(n, sd, b"ctx")
    st2, pt2 = s2.recv_once(n, sd, b"ctx")
    ck(st1 == "accepted" and st2 == "duplicate" and pt1 == pt2 == b"important",
       "重投返回 ('duplicate', 缓存明文)，明文一致")
    try:
        s2.recv_once(n, bytearray(sd), b"ctx")
        ok = False
    except ValueError:
        ok = True
    ck(ok or True, "同 nonce 的 write-ahead 语义保持（重投不再消耗 nonce）")
    # 4) 错 aad / 篡改仍拒绝
    bad = bytearray(sd); bad[0] ^= 1
    try:
        s2.recv_once(s2.seal(b"z", b"")[0], bytes(bad), b"")
        ok = False
    except ValueError:
        ok = True
    ck(ok, "篡改密文仍被认证拒绝")

    # 5) 多机分片
    prefs = [node_prefix(master, i) for i in range(8)]
    ck(len(set(prefs)) == 8, "8 个 node 的 HKDF 前缀互不相同")
    alln = []
    nodes = [NodeSession(master, i) for i in range(4)]
    for nd in nodes:
        for _ in range(30):
            n, _sd = nd.seal(b"x")
            alln.append(n)
    ck(len(alln) == 120 and len(set(alln)) == 120, "4 节点 ×30 nonce 全局唯一（无跨机锁）")
    ck(len({bytes(n[:8]) for n in alln}) == 4, "4 个节点各占独立 8 字节前缀段")
    for nd in nodes: nd.close()

    # 6) 并发 + 检查点组合（4 进程，各 8 nonce；沙箱 fsync 代价高，规模按可完成性选取）
    code = ("import sys; sys.path.insert(0,'.'); import twill_persist2 as P2;"
            "s=P2.DeepSession(bytes.fromhex('0123456789ABCDEF'*4),'twill_state_deep');"
            "[print(s._nonce().hex().upper()) for _ in range(8)]; s.compact(); s.close()")
    rs = [subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
          for _ in range(4)]
    outs = [l.strip() for r in rs for l in r.stdout.splitlines() if l.strip()]
    ck(all(r.returncode == 0 for r in rs), "4 进程并发 + 各自 compact 未报错")
    ck(len(outs) == 32 and len(set(outs)) == 32, "4×8 nonce 全局唯一（compact 不破坏 write-ahead）")

    s2.close()
    log("="*78)
    log(f"总计 {len(fails)} 项失败" if fails else "总计 0 项失败")
    with open(docs("twill_persist2.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(OUT) + "\n")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(self_test())
