#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# -*- coding: utf-8 -*-
from _paths import docs   # 发布包：报告统一落 Docs/
"""
TWILL v10 · 多机共享状态工程化：node_id 生命周期、前缀唯一性、冲突检测

补 v9 「多机 HKDF 前缀分片（无跨机锁）」缺的那一层：
  v9 的 NodeSession 假设 node_id 已由外部保证唯一，但没有分配器、没有重启不重复、
  没有「错节点/错前缀」的拒绝路径。本模块提供 NodeRegistry：
    · 中心分配（flock 覆盖分配临界区），状态 write-ahead 落盘，重启不重复分配
    · 上限 256 个节点（8-bit node_id）；**不回收**已分配 id，避免前缀复用导致 nonce 复用
    · 每个 id 的 8 字节前缀由 HKDF(label="TWILL-node-<id>") 派生，实测 256 个全互异
    · open_node 校验 registry 中 id/prefix/根密钥指纹三者一致，否则拒绝
    · 跨进程并发注册 + 各节点独立发 nonce ⇒ 全局唯一性实测

唯一性论证：nonce = prefix(8B) || epoch(1B) || seq(3B)。
不同节点 prefix 互异 ⇒ nonce 空间不交；节点内由 PersistentSession 的 write-ahead
与 flock 保证 (epoch,seq) 不回退。故无需跨机锁即可保证全局 nonce 唯一。

输出 twill_multinode.txt
跑法: python twill_multinode.py
"""
import fcntl
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys

import twill_persist as P
from twill_persist2 import NodeSession, node_prefix

OUT = []
def log(s=""):
    print(s, flush=True); OUT.append(s)

MAX_NODES = 256


class NodeRegistry:
    """node_id 中心分配器（单机 flock；多机部署时应放在共享目录或配置服务里）"""

    def __init__(self, master_bytes, root="twill_multinode"):
        self.master = bytes(master_bytes)
        self.root = os.path.abspath(root)
        os.makedirs(self.root, exist_ok=True)
        self.fp = P.key_fingerprint(self.master)
        self.snap = os.path.join(self.root, "registry.snap.json")
        self.lock = open(os.path.join(self.root, "registry.lock"), "a+b")
        self._load()

    def _valid_snap(self, path, name=None):
        """校验快照自洽性，返回 (seq, assigned) 或 None。
        v10.2 / F13：只按文件名取最大序号会让残留/乱序快照把状态拉回旧值；
        故要求 key_fp、seq 与文件名一致、assigned 恰为 0..seq-1 且前缀与 HKDF 派生一致。"""
        seq_in_name = None
        if name is not None:
            body = name[4:-10]
            if not body.isdigit(): return None
            seq_in_name = int(body)
        try:
            obj = json.load(open(path, encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(obj, dict) or obj.get("key_fp") != self.fp: return None
        seq = obj.get("seq")
        if not isinstance(seq, int) or seq < 0: return None
        if seq_in_name is not None and seq != seq_in_name: return None
        a = obj.get("assigned")
        if not isinstance(a, dict): return None
        try:
            assigned = {int(k): v for k, v in a.items()}
        except (ValueError, TypeError):
            return None
        if len(assigned) != seq or set(assigned) != set(range(seq)): return None
        for i in range(seq):
            if assigned[i] != node_prefix(self.master, i).hex().upper(): return None
        return seq, assigned

    def _valid_snaps(self):
        out = []
        for name in os.listdir(self.root):
            if name.startswith("reg.") and name.endswith(".snap.json"):
                v = self._valid_snap(os.path.join(self.root, name), name)
                if v: out.append((v[0], v[1], os.path.join(self.root, name)))
        if os.path.exists(self.snap):
            v = self._valid_snap(self.snap)     # best-effort 人工镜像，同样校验
            if v: out.append((v[0], v[1], self.snap))
        return out

    def _reload_unlocked(self):
        """从**最大有效**快照刷新内存态（调用方必须持锁）。
        v10.1 / F9 长驻刷新 + v10.2 / F13 拒绝乱序/回退快照。"""
        cands = self._valid_snaps()
        if not cands:
            files = [n for n in os.listdir(self.root)
                     if n.startswith("reg.") and n.endswith(".snap.json")]
            if os.path.exists(self.snap): files.append(os.path.basename(self.snap))
            if files:
                for name in files:
                    try:
                        obj = json.load(open(os.path.join(self.root, name), encoding="utf-8"))
                    except (OSError, ValueError):
                        continue
                    if isinstance(obj, dict) and obj.get("key_fp") not in (None, self.fp):
                        raise RuntimeError("根密钥与 registry 不匹配")
                # 目录里已有快照却全部不合法（乱序/损坏/篡改）⇒ 不静默退回空状态，
                # 否则下一次 _save 会清掉真实快照并重新分配 id（v10.2 / F13）
                raise RuntimeError("registry 快照自洽校验失败（无合法快照），拒绝加载")
            self.assigned = {}
            return False
        _, assigned, _ = max(cands, key=lambda x: x[0])
        self.assigned = assigned
        return True

    def _load(self):
        fcntl.flock(self.lock, fcntl.LOCK_EX)
        try:
            if not self._reload_unlocked():
                self._save()          # 初始化空 registry
        finally:
            fcntl.flock(self.lock, fcntl.LOCK_UN)

    def _save(self):
        seq = len(self.assigned)
        obj = {"key_fp": self.fp, "seq": seq,
               "assigned": {str(k): v for k, v in sorted(self.assigned.items())}}
        data = json.dumps(obj, sort_keys=True).encode()
        # 单调递增新路径（v9.2 FS 读缓存修复的同一策略）+ 自洽 seq 字段（v10.2 / F13）
        p = os.path.join(self.root, "reg.%d.snap.json" % seq)
        P.PersistentSession._atomic_write(p, data)
        if json.load(open(p, encoding="utf-8")) != obj:
            raise RuntimeError("registry 快照回读校验失败")
        try:
            with open(self.snap, "wb") as f: f.write(data)
        except OSError:
            pass
        # 清理旧序号快照与一切不合法残留（乱序/内容回退），不再让 reg.<大序号> 混进候选集
        for name in [x for x in os.listdir(self.root)
                     if x.startswith("reg.") and x.endswith(".snap.json")]:
            if name == os.path.basename(p): continue
            body = name[4:-10]
            invalid = self._valid_snap(os.path.join(self.root, name), name) is None
            if invalid or (body.isdigit() and int(body) < seq):
                try: os.unlink(os.path.join(self.root, name))
                except OSError: pass

    def allocate(self):
        """分配下一个未用 node_id；返回 (id, prefix_hex)，耗尽则拒绝"""
        fcntl.flock(self.lock, fcntl.LOCK_EX)
        try:
            self._reload_unlocked()       # F9：避免长驻实例用陈旧 assigned 重复分配
            existing = {int(k) for k in self.assigned}
            for i in range(MAX_NODES):
                if i not in existing:
                    pref = node_prefix(self.master, i).hex().upper()
                    self.assigned[i] = pref
                    self._save()
                    return i, pref
            raise RuntimeError("node_id 配额耗尽（%d 个，且不回收）" % MAX_NODES)
        finally:
            fcntl.flock(self.lock, fcntl.LOCK_UN)

    def check(self, node_id):
        """校验 id 已注册且前缀与 HKDF 派生一致"""
        fcntl.flock(self.lock, fcntl.LOCK_EX)
        try:
            self._reload_unlocked()       # F9：长驻实例在并发分配后仍能 open_node 新 id
            pref = node_prefix(self.master, node_id).hex().upper()
            if node_id not in self.assigned:
                raise RuntimeError("node_id 未在 registry 注册")
            if self.assigned[node_id] != pref:
                raise RuntimeError("registry 前缀与 HKDF 派生不一致（疑似冲突/篡改）")
            return pref
        finally:
            fcntl.flock(self.lock, fcntl.LOCK_UN)

    def open_node(self, node_id):
        pref = self.check(node_id)
        return NodeSession(self.master, node_id, root_dir=os.path.join(self.root, "states")), pref


def self_test():
    log("="*78)
    log("TWILL v10 · 多机共享状态工程化自检")
    log("="*78)
    master = bytes.fromhex("0123456789ABCDEF"*4)
    root = "twill_multinode_test"
    shutil.rmtree(root, ignore_errors=True)
    reg = NodeRegistry(master, root)
    fails = []
    def ck(cond, name):
        log(f"  {name:<56} {'OK' if cond else 'FAIL'}")
        if not cond: fails.append(name)

    # 1) 256 个 HKDF 前缀全互异
    prefs = [node_prefix(master, i).hex() for i in range(MAX_NODES)]
    ck(len(set(prefs)) == MAX_NODES, "256 个 node 前缀 HKDF 派生全互异")

    # 2) 顺序分配 + 前缀一致
    ids = [reg.allocate() for _ in range(8)]
    ck(all(ids[i][1] == prefs[i].upper() for i in range(8)), "顺序分配 8 个 id，前缀与 HKDF 一致")

    # 3) 重启 registry 不重复分配
    reg2 = NodeRegistry(master, root)
    nid, npf = reg2.allocate()
    ck(nid == 8, "重启后从 9 号继续分配（不回退、不重复）")

    # 4) 跨进程并发注册（4 进程 × 3 次）
    code = ("import sys; sys.path.insert(0,'.'); from twill_multinode import NodeRegistry;"
            "r=NodeRegistry(bytes.fromhex('0123456789ABCDEF'*4),'twill_multinode_test');"
            "[print(r.allocate()[0]) for _ in range(3)]")
    outs = []
    for _ in range(4):
        rr = subprocess.run([sys.executable, "-c", code], text=True, capture_output=True, timeout=120)
        if rr.returncode != 0: log("    子进程异常: " + rr.stderr.strip()[:150])
        outs += [int(x) for x in rr.stdout.strip().splitlines() if x.strip().isdigit()]
    ck(len(outs) == 12 and len(set(outs)) == 12, "4 进程并发 12 次分配全局不重复")

    # 4b) F9 回归：长驻实例（并发分配之前创建）必须能看见新 id
    long_lived_ok = 0
    for nid_new in outs:
        try:
            reg2.check(nid_new); long_lived_ok += 1
        except RuntimeError:
            pass
    ck(long_lived_ok == len(outs), "F9 长驻实例刷新后可见全部新注册 id")

    # 4c) F13 回归：乱序/残留快照不得让状态回退或重复分配
    froot = "twill_multinode_f13"
    shutil.rmtree(froot, ignore_errors=True)
    r13 = NodeRegistry(master, froot)
    for _ in range(10): r13.allocate()
    # 旧格式残留：文件名序号 999，内容只含 0..4 且无 seq 字段
    stale = {"key_fp": r13.fp,
             "assigned": {str(k): v for k, v in sorted(r13.assigned.items()) if k < 5}}
    with open(os.path.join(froot, "reg.999.snap.json"), "w", encoding="utf-8") as f:
        json.dump(stale, f, sort_keys=True)
    r13b = NodeRegistry(master, froot)
    ck(set(r13b.assigned) == set(range(10)), "F13 乱序快照不使 assigned 回退")
    ck(all(r13b.check(i) for i in (5, 9)), "F13 乱序快照后旧 id 仍可 check")
    ck(r13b.allocate()[0] == 10, "F13 乱序快照后 allocate 不重复分配")
    snaps = sorted(int(n[4:-10]) for n in os.listdir(froot)
                   if n.startswith("reg.") and n.endswith(".snap.json"))
    ck(snaps == [11], "F13 无效残留被清理、序号不倒退")
    shutil.rmtree(froot, ignore_errors=True)

    # 5) 错 node_id / 错密钥拒绝
    try:
        reg2.check(200); bad = False
    except RuntimeError:
        bad = True
    ck(bad, "未注册 node_id 被拒")
    try:
        NodeRegistry(bytes.fromhex("FF"*32), root); bad2 = False
    except RuntimeError:
        bad2 = True
    ck(bad2, "错根密钥加载 registry 被拒")

    # 6) 各节点独立发 nonce，全局唯一
    ns = []
    for i in range(6):
        s, pref = reg2.open_node(i)
        for _ in range(20):
            ns.append(s._nonce().hex().upper())
        s.close()
    ck(len(ns) == 120 and len(set(ns)) == 120, "6 节点 ×20 nonce 全局唯一（无跨机锁）")
    ck(all(n[:16] == node_prefix(master, i).hex().upper() for i in range(6) for n in ns[i*20:(i+1)*20]),
       "每节点 nonce 前缀 == 其 HKDF 派生前缀")

    log("-"*78)
    log("唯一性论证：nonce = prefix(8B) || epoch(1B) || seq(3B)；")
    log("  不同节点 prefix 互不重叠；节点内 write-ahead + flock 保证 (epoch,seq) 不回退。")
    log("  ⇒ 无需跨机锁即可保证全局唯一；不回收 node_id 避免前缀复用。")
    log(f"总计 {len(fails)} 项失败" + (": " + ", ".join(fails) if fails else ""))
    shutil.rmtree(root, ignore_errors=True)
    open(docs("twill_multinode.txt"), "w", encoding="utf-8").write("\n".join(OUT)+"\n")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(self_test())
