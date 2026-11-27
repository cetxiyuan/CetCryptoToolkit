# CLAUDE.md

This file provides guidance to Claude (claude.ai/code) when working with code in this repository.

## 项目概述

CetCryptoToolkit 是一个基于 Qt 5.15.2 (MinGW, 32bit) 的密码学工具箱桌面应用，封装 OpenSSL 3.x 提供证书管理、非对称加密、对称加密、摘要/签名等功能。当前版本 2.7.0，公司 CetXiyuan。

## 构建方式

项目同时支持 qmake 和 CMake，**主力构建文件为 qmake**：

```bash
# qmake 构建（推荐）
cd CetCryptoToolkit
qmake CetCryptoToolkit.pro
mingw32-make -j4

# CMake 构建（备选）
cmake -B build -S CetCryptoToolkit
cmake --build build
```

依赖的外部库（已预置在 `CetCryptoToolkit/libs/`）：
- `libcrypto-3.dll` / `libssl-3.dll` — OpenSSL 3.x（链接使用）
- `libcrypto-1_1.dll` / `libssl-1_1.dll` — OpenSSL 1.1.x（历史遗留，未链接）
- `openssl.exe` — 命令行工具（`genCertificateOpenssl()` 等兼容路径使用）
- `CetProductWizard.dll` — 产品向导插件（通过 Qt 插件接口加载）

## 代码架构

```
CetCryptoToolkit/
├── main.cpp                    # 入口，高 DPI 设置、样式初始化
├── version.h                   # 版本号统一定义
├── mainwindow/                 # 主窗口（UI + 业务调度）
│   ├── mainwindow.h/cpp        # 所有功能的入口调度层
│   └── mainwindow.ui           # Qt Designer UI 文件
├── modules/                    # 核心功能模块
│   ├── opensslhelper/          # OpenSSL 封装层（最核心）
│   │   ├── opensslhelper.h/cpp # 直接调用 OpenSSL C API
│   └── certificatemanager/     # 证书管理对话框
│       ├── certificatemanager.h/cpp
│       └── certificatemanager.ui
├── interfaces/                 # Qt 插件接口定义（纯虚接口）
│   ├── cetlogmanagerinterface.h    # 日志管理插件
│   ├── cetlicenseinterface.h       # 授权管理插件
│   ├── cetupdateinterface.h        # 更新插件
│   └── cetprogressinterface.h      # 进度插件
└── libs/                       # 预编译动态库
```

## 核心设计模式

**插件加载**：`CetToolPluginContext::loadPlugin()` 在运行时动态加载 `CetProductWizard.dll`，通过 `CetLogManagerInterface`、`CetLicenseInterface`、`CetUpdateInterface`、`CetProgressInterface` 等纯虚接口使用功能，与具体实现解耦。

**双实现路径**：`CertificateManager` 中证书生成有两套实现：
- `genCertificateCode()`：直接调用 OpenSSL C API（默认路径，`USE_OPENSSL_TOOL_HANDLER=0`）
- `genCertificateOpenssl()`：调用外部 `openssl.exe` 工具（调试/兼容路径）

**OpenSSLHelper 职责**：所有 OpenSSL 操作的唯一封装点，包含密钥对生成、证书签发、CSR 流程、AES/SM4 对称加密、RSA/EC/SM2 非对称加密、摘要与签名验证。

## 证书层级结构

默认支持三级 PKI：
1. **一级根证书**（RootCA）— `pathlen:1`，自签
2. **二级根证书**（SubCA）— `pathlen:0`，由 RootCA 签发
3. **终端证书**（EndEntity）— 由 SubCA 签发，含 SAN 扩展

默认输出目录：`<应用目录>/dir-certs/`

## 版本号约定

版本编码 `(X.Y.Z)(CXYQKabcd.CCTKnnn.XYZ)`：
- `CXYQK5152` = Qt 5.15.2
- `CCTK270` = CetCryptoToolkit v2.7.0
- `GA32` = 年月日编码（当前 = 2026-10-22）

修改版本时只需编辑 `version.h` 中的 `VER_MAJOR/VER_MINOR/VER_MICRO` 和 `RELEASE_DATE`；**版本号真值唯一出处为 `version.h`**，其余文档勿再抄写完整值。

## HTML 文档要求

### 1. 样式统一
- **页面主体**：白色（`#ffffff`）或浅灰色背景（`#fafafa`），深色文字（`#1e2a3e` 或 `#3b3f46`），禁止深色或黑色背景。
- **代码块**：使用深色背景（推荐 `#1e1e1e`、`#282c34` 或 `#2d2d2d`），搭配语法高亮（关键字、字符串、注释、函数名等使用对比鲜明的亮色）。
- **表格、引用、列表**：保持浅色系，使用柔和的边框和底色（如 `#f6f8fa` 背景，`#e2e8f0` 边框）。
- 页面最大宽度 `1000px`，居中显示，移动端自适应；代码块支持横向滚动（`overflow-x: auto`）。

### 2. 语法高亮
- 必须支持至少以下语言：C、C++、Python、Bash、JavaScript、Markdown、JSON、YAML。
- 推荐使用 **highlight.js** 或 **Prism.js**，并加载对应语言插件。若使用纯 CSS 方案，需覆盖常见 token 类型。
- **重要**：highlight.js 的深色主题 CSS（如 `atom-one-dark`）会覆盖所有 `code` 元素的背景色，导致行内代码也变成深色背景。必须对行内代码加 `!important` 强制覆盖：
  ```css
  #doc-content code:not(pre code) {
    background: #f0f4f8 !important;
    color: #c7254e !important;
  }
  ```
- **重要**：highlight.js 无法识别的语言（如 `.pro`、`.iss` 等）不会着色，代码块文字会继承深色主题的暗色，在深色背景上看不清。必须为 `pre code` 设置默认浅色文字：
  ```css
  #doc-content pre code {
    color: #abb2bf;  /* 默认浅灰，hljs 着色后会覆盖此值 */
  }
  ```

### 3. 一键复制全文
- 每个 HTML 文档顶部或右上角有一个 **[Copy]** 按钮。
- 点击按钮复制**整个文档的正文纯文本**（不含按钮、页脚、YAML Frontmatter 等界面元素，但保留段落结构、列表符号、代码块内的缩进与换行）。
- 复制成功后显示短暂提示（如"✅ 已复制全文"），提示浮层需位于页面底部中央，2 秒后自动消失。

### 4. 代码块独立复制
- 每个 `<pre><code>` 代码块右上角增加一个小型"📋 复制"按钮。
- 点击仅复制该代码块内的文本内容，不影响其他内容。
- 如果无法为每个代码块生成独立按钮，则至少保证全文复制时代码块格式完整（不会丢失缩进或变成连续文本）。

### 5. 修复与优化
- 自动修复常见 Markdown 格式错误：
  - 标题 `#标题` → `# 标题`
  - 列表 `-条目` → `- 条目`
  - 代码块标记未闭合时补全
- 忽略 YAML Frontmatter（`--- ... ---` 块），不显示在正文中；但将其中的 `title` 字段值用于 HTML `<title>` 标签。
- 相对路径资源（如图片）需转换为有效路径，或将图片复制到输出目录并更新引用。
- 每页底部添加一行：`📄 文档转换 · 笔名 CetXiyuan`。

### 6. 输出格式与编码
- 使用 `UTF-8` 编码，文档类型为 `<!DOCTYPE html>`。
- **单个 `.md` 文件**：直接输出完整的 HTML 代码。
- **多个 `.md` 文件**：输出一个独立的 **Python 脚本**（依赖 `markdown` 和 `pygments` 或 `highlight.js` 的本地库），该脚本读取所有 `.md` 文件，按上述要求生成对应的 `.html` 文件。
- html文档统一保存到 `docs/html/` 目录下。
- 若 Markdown 中包含本地图片，脚本须将图片复制到 `docs/html/assets/` 并更新引用路径（保留相对目录结构）。

---

## 🔍 全量审核协议（DoD · 2026-11-27 定版）

> 触发词：用户说"**全量审核 / 全量检验 / 审核所有文档 / 一次做完**"时，**严格按本协议执行**——用于终结"每次审核都能找到新问题"的循环。
> **适用对象**：本项目全部文档（`README.md` / `CHANGELOG.md` / `docs/*.md` / `CLAUDE.md`），含其与源码、脚本的比对。

### 第 0 条 · 防重开铁律（专治"每次问一下就又找到新的"）

> 基线一旦冻结，任何"新发现"**先归类、后处理**，禁止直接当"新问题"重开审核：

| 归类 | 判据 | 处理 |
|------|------|------|
| **A 已改动** | 冻结后该文件被修改过 | 重跑对应检查即可核；**不算新问题** |
| **B 新决策** | 不在「固定维度」7 项内的判断/取舍 | 单列「需你决策」，**不重审** |
| **C 真漏项** | 属 7 维内、基线冻结时漏判 | **唯一允许重开**；须写明"上轮为何漏" + 补进 `docs/doc_check.py` |
| **D 归档** | 不影响收尾 | 记「🟢 归档」，**不再提** |

> 除 **C** 外，**同一批未改动的文字禁止换方法反复深挖**。若对 A/B/D 类再次重开 → 是上轮没收敛（审核者责任），须把该项**机器化**，而不是再开一轮人眼审核。

### 三个铁律

1. **闭集维度**——审核维度**固定、封闭**（下表 7 项），**不新增视角**。不在 7 项里发现的东西 → 按第 0 条归 **B 新决策**，**单列**。
2. **先审后改**——第一轮**只产出问题清单**（文件:行号 + 严重度），**不改文件**；用户确认后再改。**不得边审边改**——改动本身会制造新的"改了 A 没改 B"。
3. **问题沉淀为回归测试**——每发现一个**机器可查**的问题 → **写进 `docs/doc_check.py`**。同类问题**机器永久堵死**，不再靠"下次人工审核"发现。
   > ✅ 该脚本已建立：**`docs/doc_check.py`**。**每次改完文档必跑**：`python docs/doc_check.py`，输出 `✅ 通过` 才算收尾。

### 固定维度（7 项，逐项判定，不许跳项）

| # | 维度 | 判定内容 |
|---|------|----------|
| ① | **外部事实** | 每个 OpenSSL / Qt API 行为、算法参数（padding / 模式 / 密钥长度 / 曲线名）、OID、错误码、命令行语法——**查官方文档或头文件核验**（不得凭记忆；查不到就标"未能查证"） |
| ② | **源码↔文档一致性** | 文档描述的每个函数签名 / 参数 / 常量 / 默认值 / 输出目录 / 文件路径 == 实际源码（`opensslhelper.*`、`version.h`、`mainwindow.*`、`libs/`） |
| ③ | **版本与时效** | `version.h` 的 `VER_MAJOR/VER_MINOR/VER_MICRO`、`RELEASE_DATE`、`PATCH_PACKET` == `CHANGELOG.md` 最新条目 == 各文档 / `README.md` 中出现的版本号；依赖版本（OpenSSL 3.x / Qt 5.15.2 MinGW 32bit）表述一致 |
| ④ | **SSOT** | 完整值是否在多处维护（应"一处完整值、别处只写指针"）：版本号唯一出处 `version.h`；目录结构唯一出处 CLAUDE.md；API 签名唯一出处源码；变更历史唯一出处 `CHANGELOG.md` |
| ⑤ | **功能×文档矩阵** | 行=功能（密钥对生成 / 证书签发 / CSR / 三级 PKI / AES / SM4 / RSA / EC / SM2 / 摘要 / 签名验签 / 证书管理 / 插件加载 / 授权），列=文档（`README` / `CHANGELOG` / `API参考` / `架构设计` / `构建与运行指南` / `维护者指南`），逐格判 **缺失 / 过时 / 正确 / 不适用** |
| ⑥ | **脚本↔文档** | `docs/generate_html.py` 产出 == md 原文（输入清单见脚本 `main()` 内 `md_files` + `root_md_files`，含根目录 `README`/`CHANGELOG`）；构建文件（`CetCryptoToolkit.pro` / `CMakeLists.txt`）== 《构建与运行指南》；`libs/` 实际 DLL == 文档所列 |
| ⑦ | **死链/配对/格式** | md↔html 配对（**排除 `CLAUDE.md`——无 html 属设计如此**）、内链、表格断裂、旧值残留（旧版本号 / 旧函数名 / 旧路径） |

### 输出格式（固定）

```
一、问题清单（🔴/🟡）—— 每条 = 文件:行号 + 现状 + 应为 + 严重度
二、需你决策（单列，不算"问题"）
三、🟢 归档（不影响收尾）
四、本轮沉淀进 doc_check 的检查项（把机器可查的变成回归测试）
五、收尾：清单条数 + 未闭环项 + 重跑结果
```

### 收敛判据

- 改完 → **重跑同一 7 维**，直到**本轮零新增**；
- 若仍冒新项 → 按**第 0 条**归类：只有 **C 真漏项** 才允许继续，且须写明"上轮为何漏" + 把该项**补进 `docs/doc_check.py`**（机器化，杜绝复发）；
- 相对收敛的定义：**机器护栏能查的永远为 0**（`python docs/doc_check.py` → `✅ 通过`）；残留的只应是「脚本够不着的判断/决策类」（**B 类**，单列，交用户拍板）。

### ✅ 审定基线——"最终版"的可证判据

> **"最终版"的定义**：`python docs/doc_check.py` 输出 **`✅ 通过`** **且**下表对应行未被改动 → **无需重审**。
> 此后只会冒出两类东西：① **文件被改**（第 0 条 **A 类**，重跑即核）；② **新决策**（**B 类**，单列交用户拍板）。
> ⚠️ **禁止对同一批"未改动"的文字反复换方法深挖**——"这次又找到新的"= 上轮没按本协议收敛，须把该项**机器化**，而不是再来一轮人眼审核。

| 维度 | 覆盖 | 状态 | 冻结日 |
|------|------|------|--------|
| ① 外部事实 | OpenSSL/Qt API、算法参数、OID | ✅ 已冻结（抽查通过） | 2026-11-27 |
| ② 源码↔文档 | 签名/常量/路径逐条比对 | ✅ 已冻结（`cetcaninterface.h`/`loadPlugin` 已修） | 2026-11-27 |
| ③ 版本与时效 | version.h ↔ CHANGELOG ↔ 文档/README | ✅ 已冻结（全对齐 **2.7.0**） | 2026-11-27 |
| ④ SSOT | 版本/目录/签名唯一出处 | ✅ 已冻结（版本块加 SSOT 横幅） | 2026-11-27 |
| ⑤ 功能×文档矩阵 | 14 功能 × 6 文档 | ✅ 已冻结（无整篇缺失） | 2026-11-27 |
| ⑥ 脚本↔文档 | generate_html.py / 构建文件 / lib DLL | ✅ 已冻结（libs 已补注） | 2026-11-27 |
| ⑦ 死链/配对/格式 | 配对 / 内链 / 表格 / 旧值 | ✅ 已冻结（配对 6↔6；空列已修） | 2026-11-27 |

> **状态取值**：`未落地`（脚本未建）/ `⏳ 待审` / `✅ 已冻结`。**本轮 2026-11-27 人工 7 维 0 遗留、且 `doc_check.py` → `✅ 通过` 后冻结**。

**机器护栏（`docs/doc_check.py`，✅ 状态：`已落地` · 2026-11-27）**：A md↔html 配对（**排除 `CLAUDE.md`**）· B 内链/死链 · C 表格断裂/列数不齐 · D 版本号一致性（version.h ↔ CHANGELOG ↔ 文档）· E 旧值残留 · F 源码符号存在性（文档提到的函数/常量在源码中存在）。

> **首轮已修项**（2026-11-27 · dim ③/②/④/⑥/⑦）：文档全部对齐 **2.7.0**，CHANGELOG 补 **[2.6.0]/[2.7.0]**；删不存在的 `cetcaninterface.h`；`MainWindow::loadPlugin`→`CetToolPluginContext::loadPlugin`；libs/ 补注 OpenSSL 1.1 遗留 + `openssl.exe`；API/MAINT 版本块加 SSOT 横幅；空列已修。
> **残留（决策类，非"问题"）**：`MAINT:119` 示例提交信息为历史 V2.5.0（属示例，不改）；`libs/` 1.1 遗留 DLL 是否清理待定（见 D4）。
