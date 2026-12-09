#!/usr/bin/env python3
# ---------------------------------------------------------------------------
# ic7610_slotcheck.py — A/B slot self-check for Icom IC-7610 SPI flash dumps.
#
# Purpose: given one 8 MiB full-chip dump, verify that slot A and slot B are
#          each structurally valid, decode their version strings, and print the
#          hashes needed to decide whether a "brick" is an incomplete write or
#          a firmware that simply does not boot.
#
# Two slot-header layouts are detected automatically:
#   single u32  (IC4171, main CPU flash): header = ulen, LZSS stream at +4
#   two u32     (IC6211, second flash):   header = clen + ulen, stream at +8
#
# Usage:
#   python ic7610_slotcheck.py dump.bin                  # inspect one dump
#   python ic7610_slotcheck.py bad.bin --ref good.bin     # slot-by-slot compare
# Exit code: 0 = all slots valid, 1 = at least one slot failed.
# Standard library only; no third-party dependencies.
# The docstring below is the original Chinese description of the format.
# ---------------------------------------------------------------------------
"""ic7610_slotcheck.py - IC-7610 SPI Flash 双槽自检工具（支持 IC4171 / IC6211）

用途：验证一份整片 dump（8 MiB）里的 A/B 槽是否各自完整、可解压，
     并给出固件版本标识与哈希，用于判断"变砖"是写入不完整还是固件本身问题。

支持两种槽头格式（依据实测，自动识别）：
  单字长（IC4171 主 CPU Flash）：
      槽头 = u32 ulen，LZSS 流从 +4 开始
  双字长（IC6211 第二颗 Flash）：
      槽头 = u32 clen, u32 ulen，LZSS 流从 +8 开始；解压消耗字节应 ≈ clen

布局：
  0x000000-0x00FFFF  引导区（bootloader）
  0x010000-0x3FFFFF  A 槽
  0x400000-0x7EFFFF  B 槽
  0x7F0000-0x7FFFFF  槽标记区

LZSS 参数与 Icom RZ/A1 系列一致：4096 环、游标 0xFEE、LSB 先出标志、
len=(hi&15)+3，index = lo | ((hi&0xF0)<<4)。
算法来自 sq6emm/ic7610-bring-your-own-firmware（MIT），此处仅做校验用途。

用法：
  python ic7610_slotcheck.py 123.bin
  python ic7610_slotcheck.py 2345.bin --ref other.bin
  python ic7610_slotcheck.py IC6211OK.bin --ref 读回.bin
"""
import argparse
import hashlib
import struct
from pathlib import Path

SLOTS = {"A": 0x10000, "B": 0x400000}
SLOT_END = {"A": 0x400000, "B": 0x7F0000}
ARM_VECTOR = bytes.fromhex("18f09fe5")
MIN_LEN, MAX_LEN = 0x1000, 0x800000


def lzss(data, expected, ring=4096, cursor=0xFEE):
    buf = bytearray(ring)
    buf[cursor - 2:cursor] = b"\0\0"
    out = bytearray()
    pos = 0
    flags = 0
    cur = cursor
    while len(out) < expected and pos < len(data):
        flags >>= 1
        if not flags & 0x100:
            flags = data[pos] | 0xFF00
            pos += 1
        if flags & 1:
            out.append(data[pos])
            buf[cur] = data[pos]
            cur = (cur + 1) & (ring - 1)
            pos += 1
        else:
            lo, hi = data[pos], data[pos + 1]
            pos += 2
            index = lo | ((hi & 0xF0) << 4)
            length = (hi & 0x0F) + 3
            for j in range(length):
                if len(out) >= expected:
                    break
                v = buf[(index + j) & (ring - 1)]
                out.append(v)
                buf[cur] = v
                cur = (cur + 1) & (ring - 1)
    return bytes(out), pos


def parse_slot(raw, lo, hi):
    """返回 (kind, hdr_desc, img, used) 或 (None, 原因, None, None)。

    先按双字长（clen, ulen）试，再按单字长（ulen）试：
    判据是解压结果必须以 ARM 向量表开头且长度精确等于 ulen，
    双字长还要求消耗字节与 clen 相差不超过 5%。
    """
    if lo + 8 > len(raw):
        return None, "越界", None, None

    u1, u2 = struct.unpack_from("<II", raw, lo)
    if u1 == 0xFFFFFFFF and u2 == 0xFFFFFFFF:
        return "empty", "全 0xFF", None, None

    # 双字长格式（IC6211）
    if MIN_LEN <= u1 <= MAX_LEN and MIN_LEN <= u2 <= MAX_LEN:
        img, used = lzss(raw[lo + 8:hi], u2)
        if len(img) == u2 and img[:4] == ARM_VECTOR and abs(used - u1) <= u1 * 0.05:
            return "dual", f"clen={u1} ulen={u2}", img, used

    # 单字长格式（IC4171）
    if MIN_LEN <= u1 <= MAX_LEN:
        img, used = lzss(raw[lo + 4:hi], u1)
        if len(img) == u1 and img[:4] == ARM_VECTOR:
            return "single", f"ulen={u1}", img, used

    return "invalid", f"槽头 u32={u1:#010x} / {u2:#010x}", None, None


def version_tag(img):
    head = img[:0x200]
    i = head.find(b"SX3")
    if i < 0:
        return "未找到版本标识"
    return head[i:i + 16].split(b"\0")[0].decode("ascii", "replace").strip()


MARKERS = {"组件版本 0x7EFFF0": 0x7EFFF0, "槽标记 0x7F0000": 0x7F0000}


def marker_tags(raw):
    """读标记区。写入未提交/中断时，0x7F0000 会整段全 FF。"""
    out = {}
    for label, off in MARKERS.items():
        seg = raw[off:off + 16]
        if seg.count(0xFF) == len(seg):
            out[label] = "全 0xFF（未写入）"
            continue
        txt = seg.split(b"\0")[0].decode("ascii", "replace").strip()
        out[label] = txt if txt.isprintable() and txt else seg.hex(" ")
    return out


def dump_slots(raw, label):
    """解析全部槽，返回 {槽名: img}。"""
    print(f"文件 {label}")
    print(f"  大小 {len(raw)} ({len(raw)/1048576:.2f} MiB)  sha256 {hashlib.sha256(raw).hexdigest()}")
    if len(raw) != 0x800000:
        print("  ! 不是标准 8 MiB 整片镜像，后续判断可能不准")

    imgs = {}
    kinds = set()
    for name, off in SLOTS.items():
        kind, desc, img, used = parse_slot(raw, off, SLOT_END[name])
        if kind == "empty":
            print(f"  槽{name} 空（全 0xFF）")
            continue
        if img is None:
            print(f"  槽{name} **无效**  {desc}")
            continue
        kinds.add(kind)
        tail_ff = raw[off + (8 if kind == "dual" else 4) + used:
                     off + (8 if kind == "dual" else 4) + used + 64].count(0xFF)
        fmt = "双字长" if kind == "dual" else "单字长"
        print(f"  槽{name} [{fmt}] {desc}  解压 {len(img)}  B  "
              f"LZSS流消耗 {used}  B  版本 {version_tag(img)!r}")
        print(f"       sha256 {hashlib.sha256(img).hexdigest()}")
        print(f"       流后 64 B 中 0xFF {tail_ff}/64 "
              f"{'（尾部干净，写入完整）' if tail_ff > 32 else '（尾部有残留数据）'}")
        imgs[name] = img

    if len(imgs) == 2:
        d = sum(1 for x, y in zip(imgs["A"], imgs["B"]) if x != y)
        ratio = d / len(imgs["A"]) * 100
        print(f"  A/B 差异 {d} 字节 ({ratio:.3f}%) "
              f"{'→ 两槽同一固件，无旧版回退' if ratio < 5 else '→ 两槽不同版本，存在回退'}")
    for label, val in marker_tags(raw).items():
        print(f"  {label}: {val}")
    return imgs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dump")
    ap.add_argument("--ref", default=None, help="另一份 dump，用于逐槽比对")
    a = ap.parse_args()

    raw = Path(a.dump).read_bytes()
    imgs = dump_slots(raw, a.dump)

    if a.ref:
        ref_raw = Path(a.ref).read_bytes()
        print(f"\n与参考镜像 {a.ref} 比对：")
        rims = dump_slots(ref_raw, a.ref)
        same_n = 0
        bad = []
        for name in SLOTS:
            if name in imgs and name in rims:
                same = imgs[name] == rims[name]
                same_n += same
                if not same:
                    bad.append(name)
                print(f"  槽{name} {'完全相同 ✓' if same else '不同 ✗'}"
                      f"（参考版本 {version_tag(rims[name])!r}）")
            elif name in imgs:
                bad.append(name)
                print(f"  槽{name} 参考镜像中不可解，无法比对 ✗")
            elif name in rims:
                bad.append(name)
                print(f"  槽{name} 本镜像不可解，参考完整 ✗")

        print()
        if not bad and same_n == len(SLOTS):
            print("结论：写入校验通过 —— 全部槽与参考镜像逐字节一致，可上机。")
        elif same_n == 0:
            print("结论：完全不一致 —— 写入未生效（查夹子接触、擦除是否执行、是否写错芯片）。")
            raise SystemExit(1)
        else:
            print(f"结论：部分不一致（槽 {','.join(bad)}）—— 擦除后重写，勿上机。")
            raise SystemExit(1)


if __name__ == "__main__":
    main()
