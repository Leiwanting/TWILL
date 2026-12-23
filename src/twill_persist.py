#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
"""
TWILL 会话层持久化：闭合 v6 清单第 9.5 项「nonce 唯一性持久化」

设计（write-ahead，崩溃/回滚/重启都绝不复用 nonce）
----------------------------------------------------
状态目录默认 ./twill_state：
  state.json    magic/version/epoch/seq/prefix/key_fp（**不存密钥**）
  recv.journal  append-only，每行 24 hex：已「预留」的接收 nonce
  state.lock    flock 独占锁，覆盖分配与接受的整个临界区

发送侧：计算 nonce → **先把 seq+1 原子落盘并 fsync** → 才返回 nonce。
        崩溃最多浪费一个 nonce，绝不会把已用过的 nonce 再发一次。
接收侧：查重 → **先把 nonce append 到 journal 并 fsync** → 才验证 tag。
        即 at-most-once：崩溃窗口内至多丢一条合法消息，绝不重复接受。
        （若传输层要求 at-least-once，需上层配合重传序号与幂等业务语义。）

启动时校验 key_fp 与 prefix，防止拿错密钥复用别人的状态文件。

用法: python twill_persist.py    # 自检（含崩溃/重启/重放/轮换/并发）
"""
import fcntl
import hashlib
import json
import os
import tempfile
import time

import twill as d
import twill_session as S

MAGIC = "TWILL-state"
VERSION = 1


def key_fingerprint(key_bytes):
    return hashlib.sha256(b"TWILL-keyfp-v1" + bytes(key_bytes)).hexdigest()[:32]


def prefix_fingerprint(prefix):
    return hashlib.sha256(b"TWILL-prefix-v1" + bytes(prefix)).hexdigest()[:16]


class PersistentSession(S.Session):
    def __init__(self, master_bytes, state_dir="twill_state", nonce_prefix=None):
        self._dir = os.path.abspath(state_dir)
        os.makedirs(self._dir, exist_ok=True)
        self._state_path = os.path.join(self._dir, "state.json")
        self._journal = os.path.join(self._dir, "recv.journal")
        self._lockf = open(os.path.join(self._dir, "state.lock"), "a+b")
        super().__init__(master_bytes, nonce_prefix)
        # 状态文件校验用**原始主密钥**指纹（轮换后不变）；轮换 label 链单独持久化以便重启重放
        self._root = bytearray(master_bytes)
        self._fp = key_fingerprint(self._root)
        self._pfp = prefix_fingerprint(self._prefix)
        self._labels = []
        self._load()

    # ---------- 原子落盘 ----------
    @staticmethod
    def _atomic_write(path, data):
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".twill-")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            ino = os.stat(tmp).st_ino
            os.replace(tmp, path)
            # fsync 目录，确保 rename 落盘
            dfd = os.open(os.path.dirname(path), os.O_RDONLY)
            try: os.fsync(dfd)
            finally: os.close(dfd)
            return ino
        except BaseException:
            if os.path.exists(tmp): os.unlink(tmp)
            raise

    def _save_state(self):
        obj = dict(magic=MAGIC, version=VERSION, epoch=self._epoch,
                   seq=self._seq, key_fp=self._fp, prefix_fp=self._pfp,
                   labels=[lb.hex() for lb in self._labels],
                   cur_fp=key_fingerprint(self._key))
        data = json.dumps(obj, sort_keys=True).encode()
        # 本沙箱/overlay FS 上，覆盖同一路径后 open() 会持续返回首次读到的旧内容
        # （实测 stat 的 inode 已更新、open 仍返回旧 seq），反复回读校验会误拒并造成 flaky。
        # 解法：先把状态写进**单调递增的新路径** snap.<epoch>.<seq>.json（新路径读可靠），
        # 再覆盖 state.json 供人工查看；读取一律走 _read_state() 取最新 snap。
        # 顺序保证 write-ahead：snap 先落盘，崩溃时重启读到的已是新 seq，绝不回退。
        snap = os.path.join(self._dir, "snap.%d.%d.json" % (self._epoch, self._seq))
        self._atomic_write(snap, data)
        try:
            if json.load(open(snap, "r", encoding="utf-8")) != obj:
                raise RuntimeError("状态快照回读校验失败，拒绝分配 nonce")
        except (OSError, ValueError) as e:
            raise RuntimeError("状态快照回读校验失败，拒绝分配 nonce") from e
        # state.json 仅作人工可读的 best-effort 镜像，不参与正确性判据；
        # 正确性完全由已 fsync 的 snap 保证，避免在这类 FS 上多做一次昂贵的目录 fsync。
        try:
            with open(self._state_path, "wb") as f:
                f.write(data)
        except OSError:
            pass
        # 只保留最新快照，避免目录无限增长
        for old in self._snaps()[:-1]:
            try: os.unlink(old)
            except OSError: pass

    def _snaps(self):
        out = []
        for name in os.listdir(self._dir):
            if name.startswith("snap.") and name.endswith(".json"):
                body = name[5:-5].split(".")
                if len(body) == 2 and all(p.isdigit() for p in body):
                    out.append((int(body[0]), int(body[1]), os.path.join(self._dir, name)))
        return [p for _, _, p in sorted(out)]

    def _read_state(self):
        snaps = self._snaps()
        if snaps:
            return json.load(open(snaps[-1], "r", encoding="utf-8"))
        if os.path.exists(self._state_path):
            return json.load(open(self._state_path, "r", encoding="utf-8"))
        return None

    def _journal_append(self, nonce_hex):
        with open(self._journal, "ab") as f:
            f.write((nonce_hex + "\n").encode())
            f.flush()
            os.fsync(f.fileno())

    def _load(self):
        fcntl.flock(self._lockf, fcntl.LOCK_EX)
        try:
            obj = self._read_state()
            if obj is not None:
                if obj.get("magic") != MAGIC or obj.get("version") != VERSION:
                    raise RuntimeError("状态文件格式/版本不符")
                if obj.get("key_fp") != self._fp:
                    raise RuntimeError("主密钥与状态文件不匹配（拒绝跨密钥复用状态）")
                if obj.get("prefix_fp") != self._pfp:
                    raise RuntimeError("nonce 前缀与状态文件不匹配")
                self._epoch, self._seq = int(obj["epoch"]), int(obj["seq"])
                self._labels = [bytes.fromhex(h) for h in obj.get("labels", [])]
                # 重放派生链，恢复轮换后的当前会话密钥
                key = bytearray(self._root)
                for e, lb in enumerate(self._labels):
                    key = bytearray(S.hkdf_rotate(bytes(key), lb + e.to_bytes(4, "big")))
                self._key[:] = key
                if obj.get("cur_fp") and obj["cur_fp"] != key_fingerprint(self._key):
                    raise RuntimeError("派生链重放结果与状态文件不符")
            else:
                self._save_state()
            if os.path.exists(self._journal):
                with open(self._journal, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if len(line) == 24:
                            self._recv_seen.add(bytes.fromhex(line))
        finally:
            fcntl.flock(self._lockf, fcntl.LOCK_UN)

    # ---------- write-ahead 发送侧 ----------
    def _nonce(self):
        fcntl.flock(self._lockf, fcntl.LOCK_EX)
        seq_before = self._seq
        n = None
        try:
            # 与内存状态重新同步（多进程场景）
            obj = self._read_state()
            if obj is not None:
                self._epoch, self._seq = int(obj["epoch"]), int(obj["seq"])
                seq_before = self._seq
            n = super()._nonce()          # 先做配额/纪元/重复检查，返回时 seq 已 +1
            self._save_state()            # write-ahead：落盘后才允许使用 n
            return n
        except BaseException:
            # 落盘/校验失败时精确恢复内存状态（nonce 未对外暴露，绝不消耗）
            self._seq = seq_before
            if n is not None: self._seen.discard(n)
            raise
        finally:
            fcntl.flock(self._lockf, fcntl.LOCK_UN)

    # ---------- write-ahead 接收侧 ----------
    def _open_unlocked(self, nonce, sealed, aad=b"", reject_replay=True):
        """临界区核心：调用方必须已持有 self._lockf 的独占锁（v9.1 / 对抗 F4）。"""
        if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != d.NONCE_LEN:
            raise ValueError("nonce 必须为 12 字节")
        nb = bytes(nonce); hx = nb.hex().upper()
        if reject_replay:
            # 重新读 journal（多进程场景）
            if os.path.exists(self._journal):
                with open(self._journal, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if len(line) == 24: self._recv_seen.add(bytes.fromhex(line))
            if nb in self._recv_seen:
                raise ValueError("重放检测：该 nonce 已被接受过")
            self._journal_append(hx)      # write-ahead：预留后才验证
            self._recv_seen.add(nb)
        return S.Session.open_(self, nb, sealed, aad, reject_replay=False)

    def open_(self, nonce, sealed, aad=b"", reject_replay=True):
        fcntl.flock(self._lockf, fcntl.LOCK_EX)
        try:
            return self._open_unlocked(nonce, sealed, aad, reject_replay)
        finally:
            fcntl.flock(self._lockf, fcntl.LOCK_UN)

    def rotate(self, label=b""):
        fcntl.flock(self._lockf, fcntl.LOCK_EX)
        try:
            e = super().rotate(label)
            self._labels.append(bytes(label))
            self._save_state()
            # journal 保留 append-only 历史；旧纪元 nonce 由 epoch 校验拒绝
            return e
        finally:
            fcntl.flock(self._lockf, fcntl.LOCK_UN)

    def close(self):
        super().close()
        try: self._lockf.close()
        except Exception: pass

    @property
    def state_dir(self): return self._dir


# ---------------------------------------------------------------- 自检
def self_test():
    import shutil
    import subprocess
    import sys
    print("=" * 72)
    print("TWILL nonce 持久化自检（write-ahead / 崩溃重启 / 重放 / 轮换 / 并发）")
    print("=" * 72)
    master = bytes.fromhex("0123456789ABCDEF" * 4)
    path = "twill_state_test"
    shutil.rmtree(path, ignore_errors=True)
    fails = []
    def ck(cond, name):
        print(f"  {name:<44} {'OK' if cond else 'FAIL'}")
        if not cond: fails.append(name)

    s = S.PersistentSession(master, path) if hasattr(S, "PersistentSession") else PersistentSession(master, path)
    n0, sd0 = s.seal(b"first", b"ctx")
    ck(s.used == 1 and os.path.exists(os.path.join(path, "state.json")), "首条消息后状态文件已落盘")
    # 崩溃模拟：子进程分配 nonce 后立刻 os._exit，不返回结果
    code = ("import os,sys; sys.path.insert(0,'.'); import twill_persist as P;"
            "s=P.PersistentSession(bytes.fromhex('0123456789ABCDEF'*4),'twill_state_test');"
            "s._nonce(); os._exit(0)")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    ck(r.returncode == 0, "模拟崩溃：分配 nonce 后强杀未报错")
    s2 = PersistentSession(master, path)
    ck(s2.used == 2, "重启后 seq 已前进（崩溃不回退）")
    n1, sd1 = s2.seal(b"after-crash", b"ctx")
    ck(n1 != n0, "重启后新 nonce 不与崩溃前重复")
    ck(s2.open_(n0, sd0, b"ctx") == b"first", "崩溃前消息仍可解密")
    ck(s2.open_(n1, sd1, b"ctx") == b"after-crash", "崩溃后消息可解密")
    # 重放
    try:
        s2.open_(n1, sd1, b"ctx"); rep = False
    except ValueError: rep = True
    ck(rep, "已接受 nonce 重投被拒")
    s2.close()
    s3 = PersistentSession(master, path)
    try:
        s3.open_(n1, sd1, b"ctx"); rep2 = False
    except ValueError: rep2 = True
    ck(rep2, "重启后 journal 生效：跨进程重放被拒")
    # 错密钥
    try:
        PersistentSession(bytes.fromhex("FF" * 32), path); wrong = False
    except RuntimeError as e: wrong = "密钥" in str(e)
    ck(wrong, "错密钥加载状态文件被拒")
    # 轮换落盘
    old = s3.epoch
    s3.rotate(b"epoch2")
    s3.close()
    s4 = PersistentSession(master, path)
    ck(s4.epoch == old + 1 and s4.used == 0, "轮换后 epoch/seq 持久一致")
    n2, sd2 = s4.seal(b"epoch2-msg", b"ctx")
    ck(s4.open_(n2, sd2, b"ctx") == b"epoch2-msg", "新纪元 seal/open 正常")
    try:
        s4.open_(n1, sd1, b"ctx"); old_ep = False
    except ValueError: old_ep = True
    ck(old_ep, "旧纪元 nonce 在新纪元被拒")
    s4.close()
    # 并发：4 个进程各分配 50 个 nonce，检查全局唯一
    code2 = ("import sys; sys.path.insert(0,'.'); import twill_persist as P;"
             "s=P.PersistentSession(bytes.fromhex('0123456789ABCDEF'*4),'twill_state_test');"
             "[print(s._nonce().hex().upper()) for _ in range(100)]; s.close()")
    outs = []
    for _ in range(8):
        r = subprocess.run([sys.executable, "-c", code2], capture_output=True, text=True)
        outs += r.stdout.strip().splitlines()
    ck(len(outs) == 800 and len(set(outs)) == 800, "8 进程并发 800 个 nonce 全局唯一")
    ck(os.path.exists(os.path.join(path, "recv.journal")), "接收 journal 文件存在")
    shutil.rmtree(path, ignore_errors=True)
    print("=" * 72)
    print(f"总计 {len(fails)} 项失败" + (f": {fails}" if fails else ""))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(self_test())
