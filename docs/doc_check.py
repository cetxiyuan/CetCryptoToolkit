#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CetCryptoToolkit 文档一致性机器护栏（全量审核协议 · 机器护栏 A–F）。

用法:
    python docs/doc_check.py

覆盖:
    A  md↔html 配对（排除 CLAUDE.md —— 无 html 属设计如此）+ html 新鲜度
    B  内链/死链（本地 .md/.html 链接必须存在）
    C  表格断裂 / 列数不齐
    D  版本号一致性（version.h ↔ 抬头「适用版本/版本：/当前版本」↔ CHANGELOG 最新）
    E  旧值残留（CCTKnnn / RELEASE_DATE 字面量必须等于 version.h；已知旧 token 黑名单）
    F  源码符号存在性（文档提到的项目类 `Class::method`、`.h` 头文件必须存在于源码）

退出码: 0 = 通过；1 = 存在问题。
"""
import os
import re
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(BASE, "docs")
HTML_DIR = os.path.join(DOCS, "html")
SRC = os.path.join(BASE, "CetCryptoToolkit")

# 参与配对的 md（CLAUDE.md 排除）
DOC_MD = [
    os.path.join(DOCS, "CetCryptoToolkit_架构设计.md"),
    os.path.join(DOCS, "CetCryptoToolkit_API参考.md"),
    os.path.join(DOCS, "CetCryptoToolkit_构建与运行指南.md"),
    os.path.join(DOCS, "CetCryptoToolkit_维护者指南.md"),
    os.path.join(BASE, "README.md"),
    os.path.join(BASE, "CHANGELOG.md"),
]
# 参与文本检查的全部 md（含 CLAUDE.md）
ALL_MD = DOC_MD + [os.path.join(BASE, "CLAUDE.md")]

# 外部头文件白名单（不在本项目源码内）
EXT_H_WHITELIST = {"evp.h", "cettooldlls_hashes.h"}
# CLAUDE.md 协议段起点：该段含"反例"文字，扫描时剔除（其前的内容仍受检）
PROTOCOL_MARKER = "## 🔍 全量审核协议"
# 已知旧值 token 黑名单（出现即为残留）
STALE_TOKENS = ["CCTK230", "CCTK260", "G512", "G832"]

# 项目自有类（用于 `Class::method` 校验；Qt 标准类不在此列）
PROJ_CLASSES = [
    "OpenSSLHelper",
    "CertificateManager",
    "MainWindow",
    "CetToolPluginContext",
    "ProductWizard",
]

issues = []


def rep(check, msg):
    issues.append("[{}] {}".format(check, msg))


def rel(path):
    return os.path.relpath(path, BASE).replace("\\", "/")


def read(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def read_scan(path):
    """读取用于文本检查的内容；CLAUDE.md 的协议段（含反例）剔除。"""
    text = read(path)
    if os.path.basename(path) == "CLAUDE.md" and PROTOCOL_MARKER in text:
        text = text.split(PROTOCOL_MARKER)[0]
    return text


def parse_version():
    vh = read(os.path.join(SRC, "version.h"))

    def grab(pat):
        m = re.search(pat, vh)
        if not m:
            raise RuntimeError("version.h 解析失败: " + pat)
        return m.group(1).strip()

    maj = int(grab(r"#define\s+VER_MAJOR\s+(\d+)"))
    minor = int(grab(r"#define\s+VER_MINOR\s+(\d+)"))
    micro = int(grab(r"#define\s+VER_MICRO\s+(\d+)"))
    return {
        "str": "{}.{}.{}".format(maj, minor, micro),
        "cctk": "CCTK{}{}{}".format(maj, minor, micro),
        "release_date": grab(r'#define\s+RELEASE_DATE\s+"([^"]+)"'),
        "minor": minor,
    }


def check_A():
    for md in DOC_MD:
        name = os.path.basename(md)
        html = os.path.join(HTML_DIR, name[:-3] + ".html")
        if not os.path.exists(html):
            rep("A", "{} 缺少对应 html: docs/html/{}".format(rel(md), name[:-3] + ".html"))
        elif os.path.getmtime(html) < os.path.getmtime(md):
            rep("A", "{} 比其 html 新（html 未重新生成）".format(rel(md)))


def check_B():
    for md in ALL_MD:
        text = read_scan(md)
        for m in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", text):
            tgt = m.group(1).strip()
            if tgt.startswith(("http://", "https://", "#", "mailto:")):
                continue
            tgt_path = tgt.split("#")[0]
            if not tgt_path:
                continue
            full = os.path.normpath(os.path.join(os.path.dirname(md), tgt_path))
            if not os.path.exists(full):
                rep("B", "{} 死链: {}".format(rel(md), tgt))


def check_C():
    for md in ALL_MD:
        lines = read_scan(md).splitlines()
        i = 0
        while i < len(lines):
            is_head = lines[i].lstrip().startswith("|")
            has_sep = (i + 1 < len(lines)) and re.match(r"^\s*\|[\s:|-]+\|\s*$", lines[i + 1])
            if is_head and has_sep:
                hdr = lines[i].count("|")
                j = i + 2
                while j < len(lines) and lines[j].lstrip().startswith("|"):
                    if lines[j].count("|") != hdr:
                        rep("C", "{}:{} 表格列数不齐（期望 {} 列，实际 {}）".format(
                            rel(md), j + 1, hdr - 1, lines[j].count("|") - 1))
                    j += 1
                i = j
            else:
                i += 1


def check_D(v):
    cur = v["str"]
    for md in ALL_MD:
        for lineno, line in enumerate(read_scan(md).splitlines(), 1):
            m = re.search(r"(?:适用版本：CetCryptoToolkit|版本：)\s*v?(\d+\.\d+\.\d+)", line)
            if m and m.group(1) != cur:
                rep("D", "{}:{} 版本抬头 {} ≠ version.h {}".format(rel(md), lineno, m.group(1), cur))
            m = re.search(r"当前版本\s+(\d+\.\d+\.\d+)", line)
            if m and m.group(1) != cur:
                rep("D", "{}:{} 当前版本 {} ≠ {}".format(rel(md), lineno, m.group(1), cur))
            m = re.match(r"\s*#define\s+VER_MINOR\s+(\d+)", line)
            if m and int(m.group(1)) != v["minor"]:
                rep("D", "{}:{} VER_MINOR {} ≠ {}".format(rel(md), lineno, m.group(1), v["minor"]))

    cl = read(os.path.join(BASE, "CHANGELOG.md"))
    m = re.search(r"^##\s+\[(\d+\.\d+\.\d+)\]", cl, re.M)
    if m and m.group(1) != cur:
        rep("D", "CHANGELOG 最新条目 {} ≠ version.h {}".format(m.group(1), cur))


def check_E(v):
    for md in ALL_MD:
        for lineno, line in enumerate(read_scan(md).splitlines(), 1):
            for tok in STALE_TOKENS:
                if tok in line:
                    rep("E", "{}:{} 残留旧值 {}".format(rel(md), lineno, tok))
            for m in re.finditer(r"CCTK(\d+)", line):
                if "CCTK" + m.group(1) != v["cctk"]:
                    rep("E", "{}:{} 旧版本编码 CCTK{} ≠ {}".format(
                        rel(md), lineno, m.group(1), v["cctk"]))
            for m in re.finditer(r'#define\s+RELEASE_DATE\s+"([^"]+)"', line):
                if m.group(1) != v["release_date"]:
                    rep("E", "{}:{} RELEASE_DATE 值 ≠ version.h".format(rel(md), lineno))


def check_F():
    headers = {}
    h_basenames = set()
    for root, _dirs, files in os.walk(SRC):
        for fn in files:
            if fn.endswith(".h"):
                h_basenames.add(fn)
                headers[fn] = read(os.path.join(root, fn))

    for md in ALL_MD:
        text = read_scan(md)
        # 项目类 Class::method：须在真实类声明头（排除 ui_*/moc_*）中找到该方法
        for m in re.finditer(r"\b(" + "|".join(PROJ_CLASSES) + r")::(\w+)", text):
            cls, meth = m.group(1), m.group(2)
            cands = [htext for fn, htext in headers.items()
                     if not fn.startswith(("ui_", "moc_"))
                     and re.search(r"\b(?:class|struct)\s+" + re.escape(cls) + r"\b", htext)]
            if cands and not any(re.search(r"\b" + re.escape(meth) + r"\b", c) for c in cands):
                rep("F", "{}: {}::{} 未在源码类声明中找到".format(rel(md), cls, meth))
        # 引用的 .h 头文件
        for m in re.finditer(r"[A-Za-z0-9_./\\-]+\.h\b", text):
            base = m.group(0).replace("\\", "/").split("/")[-1]
            if base in EXT_H_WHITELIST or base in h_basenames:
                continue
            rep("F", "{}: 引用的头文件 {} 不存在于源码".format(rel(md), base))


def main():
    v = parse_version()
    print("CetCryptoToolkit 文档机器护栏 (doc_check.py)")
    print("version.h 真值: v{}  {}  值={}".format(v["str"], v["cctk"], v["release_date"]))
    print("-" * 60)

    check_A()
    check_B()
    check_C()
    check_D(v)
    check_E(v)
    check_F()

    if not issues:
        print("✅ 通过（A–F 全部为 0）")
        return 0

    # 去重后按 check 分组输出
    seen = set()
    for it in sorted(issues):
        if it in seen:
            continue
        seen.add(it)
        print("❌ " + it)
    print("-" * 60)
    print("❌ 存在 {} 项问题（去重后）".format(len(seen)))
    return 1


if __name__ == "__main__":
    sys.exit(main())
