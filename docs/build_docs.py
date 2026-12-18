#!/usr/bin/env python3
"""
Build standalone HTML (with interactive sidebar chapter index + scrollspy + search)
and A4 PDF (with native PDF outline bookmarks + clickable TOC with verified page numbers)
from README.md.

Usage:
    python3 docs/build_docs.py
"""

import base64
import datetime
import fcntl
import html as html_lib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import markdown

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_MD = REPO_ROOT / "docs" / "GUIDE.md"
OUT_GUIDE_MD = REPO_ROOT / "docs" / "GUIDE.md"
OUT_HTML = REPO_ROOT / "docs" / "GUIDE.html"
OUT_PDF = REPO_ROOT / "docs" / "GUIDE.pdf"

DOC_TITLE = "OpAudit 运维审计系统 — 使用、部署、配置与规则参考手册"
DOC_SHORT_TITLE = "OpAudit 运维审计系统 (v3.0)"
DOC_SUBTITLE = "功能架构 · 编译构建 · 集群与 systemd 部署 · 配置参考 · rules.yaml 规则规范 · API 与故障排查"
DOC_VERSION = "v3.0"


ARCH_SVG = """
<div class="arch-svg-wrap">
<svg viewBox="0 0 860 442" width="100%" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="系统架构拓扑图">
  <defs>
    <marker id="arrowBlue" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#2563eb"/>
    </marker>
    <marker id="arrowSlate" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#475569"/>
    </marker>
    <linearGradient id="agentHdr" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#0f172a"/>
      <stop offset="100%" stop-color="#1e3a5f"/>
    </linearGradient>
    <linearGradient id="srvHdr" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#1e3a8a"/>
      <stop offset="100%" stop-color="#1d4ed8"/>
    </linearGradient>
  </defs>

  <!-- Outer Box 1: Host Agent -->
  <rect x="8" y="8" width="844" height="236" rx="10" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.4"/>
  <rect x="8" y="8" width="844" height="30" rx="10" fill="url(#agentHdr)"/>
  <rect x="8" y="28" width="844" height="10" fill="url(#agentHdr)"/>
  <text x="22" y="28" fill="#ffffff" font-family="Noto Sans CJK SC, sans-serif" font-size="12.5" font-weight="700">被管 Linux 主机 (Agent × N) — 零监听端口 · eBPF 内核态采集与阻断</text>

  <!-- Kernel Space Box -->
  <rect x="22" y="48" width="548" height="104" rx="7" fill="#ffffff" stroke="#93c5fd" stroke-width="1.2"/>
  <text x="34" y="66" fill="#1e3a8a" font-family="Noto Sans CJK SC, sans-serif" font-size="11" font-weight="700">内核态 eBPF CO-RE + BPF LSM</text>

  <rect x="34" y="74" width="256" height="31" rx="5" fill="#eff6ff" stroke="#bfdbfe"/>
  <text x="43" y="87" fill="#0f172a" font-family="Noto Sans Mono CJK SC, monospace" font-size="9.5" font-weight="700">fentry/pty_write · tty_do_resize</text>
  <text x="43" y="100" fill="#475569" font-family="Noto Sans CJK SC, sans-serif" font-size="9">令牌桶限流 (512KB/s, 1MB突发) · loginuid/ns</text>

  <rect x="300" y="74" width="258" height="31" rx="5" fill="#fef2f2" stroke="#fecaca"/>
  <text x="309" y="87" fill="#991b1b" font-family="Noto Sans Mono CJK SC, monospace" font-size="9.5" font-weight="700">tp/execve(at) + lsm/bprm_check</text>
  <text x="309" y="100" fill="#7f1d1d" font-family="Noto Sans CJK SC, sans-serif" font-size="9">15参数解析 + CWD/路径规范化 → 同步 -EPERM</text>

  <rect x="34" y="112" width="524" height="31" rx="5" fill="#fff7ed" stroke="#fed7aa"/>
  <text x="43" y="125" fill="#9a3412" font-family="Noto Sans Mono CJK SC, monospace" font-size="9.5" font-weight="700">lsm/file_open · lsm/path_unlink · lsm/path_rmdir · lsm/inode_rename</text>
  <text x="43" y="138" fill="#7c2d12" font-family="Noto Sans CJK SC, sans-serif" font-size="9">VFS 对象级防绕过（拦截脚本/重定向/改名二进制 · 支持作用域与 exempt_comms 豁免）</text>

  <!-- RingBuf & Dual-Bank Maps Box -->
  <rect x="598" y="48" width="240" height="48" rx="7" fill="#0f172a" stroke="#334155"/>
  <text x="718" y="69" text-anchor="middle" fill="#60a5fa" font-family="Noto Sans Mono CJK SC, monospace" font-size="11" font-weight="700">BPF RingBuf</text>
  <text x="718" y="85" text-anchor="middle" fill="#cbd5e1" font-family="Noto Sans CJK SC, sans-serif" font-size="9.5">零拷贝事件流（录像 / 阻断 / 告警）</text>

  <rect x="598" y="104" width="240" height="48" rx="7" fill="#f1f5f9" stroke="#cbd5e1"/>
  <text x="718" y="124" text-anchor="middle" fill="#0f172a" font-family="Noto Sans CJK SC, sans-serif" font-size="10.5" font-weight="700">双缓冲 BPF 规则 Map (Bank 0/1)</text>
  <text x="718" y="140" text-anchor="middle" fill="#475569" font-family="Noto Sans CJK SC, sans-serif" font-size="9">cmd / target / vfs / exempt 原子切换</text>

  <!-- Arrows Kernel -> RingBuf -->
  <line x1="570" y1="72" x2="594" y2="72" stroke="#2563eb" stroke-width="1.6" marker-end="url(#arrowBlue)"/>

  <!-- User Space Agent Box -->
  <rect x="22" y="164" width="816" height="68" rx="7" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.2"/>
  <text x="34" y="182" fill="#0f172a" font-family="Noto Sans CJK SC, sans-serif" font-size="10.8" font-weight="700">用户态 Agent 守护进程 (op-audit -mode agent -c /etc/op-audit/agent.conf)</text>

  <rect x="34" y="190" width="254" height="33" rx="5" fill="#f8fafc" stroke="#e2e8f0"/>
  <text x="44" y="204" fill="#0f172a" font-family="Noto Sans CJK SC, sans-serif" font-size="9.8" font-weight="700">SessionManager 录像引擎</text>
  <text x="44" y="217" fill="#475569" font-family="Noto Sans CJK SC, sans-serif" font-size="8.8">UTF-8 修复 · 流式 .cast.gz · 阻断横幅注入</text>

  <rect x="300" y="190" width="256" height="33" rx="5" fill="#f8fafc" stroke="#e2e8f0"/>
  <text x="310" y="204" fill="#0f172a" font-family="Noto Sans CJK SC, sans-serif" font-size="9.8" font-weight="700">RuleSyncer 原子热更新</text>
  <text x="310" y="217" fill="#475569" font-family="Noto Sans CJK SC, sans-serif" font-size="8.8">中心策略同步 / SIGHUP 无撕裂热刷内核</text>

  <rect x="568" y="190" width="258" height="33" rx="5" fill="#eff6ff" stroke="#93c5fd"/>
  <text x="578" y="204" fill="#1e3a8a" font-family="Noto Sans CJK SC, sans-serif" font-size="9.8" font-weight="700">AgentClient + 断网 Spool 队列</text>
  <text x="578" y="217" fill="#1e40af" font-family="Noto Sans CJK SC, sans-serif" font-size="8.8">心跳 · 批量事件 · SHA-256 录像上传 · 补传</text>

  <!-- Arrows RingBuf -> User, User -> Maps -->
  <line x1="718" y1="96" x2="718" y2="100" stroke="#94a3b8" stroke-width="0"/>
  <path d="M 838 72 L 846 72 L 846 174 L 839 174" fill="none" stroke="#2563eb" stroke-width="1.4" marker-end="url(#arrowBlue)"/>
  <line x1="650" y1="164" x2="650" y2="155" stroke="#475569" stroke-width="1.4" marker-end="url(#arrowSlate)"/>

  <!-- Network Channel -->
  <line x1="430" y1="244" x2="430" y2="292" stroke="#2563eb" stroke-width="2" marker-end="url(#arrowBlue)"/>
  <rect x="238" y="253" width="384" height="30" rx="15" fill="#eff6ff" stroke="#2563eb" stroke-width="1.2"/>
  <text x="430" y="266" text-anchor="middle" fill="#1e3a8a" font-family="Noto Sans CJK SC, sans-serif" font-size="9.8" font-weight="700">主动出向 HTTP / HTTPS (/api/v1/agent/*)</text>
  <text x="430" y="278" text-anchor="middle" fill="#1d4ed8" font-family="Noto Sans Mono CJK SC, monospace" font-size="8.5">认证：X-Agent-ID + Bearer &lt;agent_token&gt; · 幂等去重 · 策略版本拉取</text>

  <!-- Outer Box 2: Central Server -->
  <rect x="8" y="296" width="844" height="138" rx="10" fill="#f8fafc" stroke="#93c5fd" stroke-width="1.4"/>
  <rect x="8" y="296" width="844" height="30" rx="10" fill="url(#srvHdr)"/>
  <rect x="8" y="316" width="844" height="10" fill="url(#srvHdr)"/>
  <text x="22" y="316" fill="#ffffff" font-family="Noto Sans CJK SC, sans-serif" font-size="12.5" font-weight="700">中心管理服务器 (Server × 1) — 低权限用户 op-audit · 推荐前置 Nginx HTTPS</text>

  <rect x="22" y="336" width="260" height="86" rx="7" fill="#ffffff" stroke="#cbd5e1"/>
  <text x="34" y="355" fill="#1e3a8a" font-family="Noto Sans CJK SC, sans-serif" font-size="10.8" font-weight="700">Gin REST API + JWT + RBAC</text>
  <text x="34" y="373" fill="#334155" font-family="Noto Sans CJK SC, sans-serif" font-size="9.2">· 分级账号：admin / viewer 实时鉴权</text>
  <text x="34" y="389" fill="#334155" font-family="Noto Sans CJK SC, sans-serif" font-size="9.2">· Agent 注册/心跳/事件/录像/策略接口</text>
  <text x="34" y="405" fill="#334155" font-family="Noto Sans CJK SC, sans-serif" font-size="9.2">· 全量后台操作审计 (operation_logs)</text>

  <rect x="296" y="336" width="266" height="86" rx="7" fill="#ffffff" stroke="#cbd5e1"/>
  <text x="308" y="355" fill="#1e3a8a" font-family="Noto Sans CJK SC, sans-serif" font-size="10.8" font-weight="700">SQLite (WAL) + 集中录像归档</text>
  <text x="308" y="373" fill="#334155" font-family="Noto Sans CJK SC, sans-serif" font-size="9.2">· 7张核心表：agents / policy_versions /</text>
  <text x="308" y="389" fill="#334155" font-family="Noto Sans CJK SC, sans-serif" font-size="9.2">  tty_sessions / audit_events / users ...</text>
  <text x="308" y="405" fill="#334155" font-family="Noto Sans Mono CJK SC, monospace" font-size="8.6">· records/&lt;agent_id&gt;/&lt;YYYY-MM&gt;/*.cast.gz</text>

  <rect x="576" y="336" width="262" height="86" rx="7" fill="#ffffff" stroke="#cbd5e1"/>
  <text x="588" y="355" fill="#1e3a8a" font-family="Noto Sans CJK SC, sans-serif" font-size="10.8" font-weight="700">内嵌 React Web 安全管理台</text>
  <text x="588" y="373" fill="#334155" font-family="Noto Sans CJK SC, sans-serif" font-size="9.2">· 安全态势大屏 &amp; 主机节点管理</text>
  <text x="588" y="389" fill="#334155" font-family="Noto Sans CJK SC, sans-serif" font-size="9.2">· asciinema-player 回放 + 全文检索</text>
  <text x="588" y="405" fill="#334155" font-family="Noto Sans CJK SC, sans-serif" font-size="9.2">· 策略在线编辑、版本发布与全网热生效</text>
</svg>
</div>
"""


def github_slug(text: str) -> str:
    """Reproduce GitHub Markdown heading anchor slug for remapping internal links."""
    s = re.sub(r"<[^>]+>", "", text)
    s = html_lib.unescape(s).strip().lower()
    s = re.sub(r"[^\w\u4e00-\u9fff\s-]", "", s)
    s = re.sub(r"\s+", "-", s)
    return s


def sync_guide_md(raw_md: str) -> None:
    """Keep docs/GUIDE.md synchronized with README.md (adjusting relative repo paths)."""
    text = raw_md
    text = re.sub(
        r"^> .*docs/GUIDE\.md.*\n?",
        "> 本文档同时提供带左侧交互章节索引的离线 HTML（[GUIDE.html](GUIDE.html)）与带书签大纲和页码目录的 PDF（[GUIDE.pdf](GUIDE.pdf)）；修改 `README.md` 后运行 `make docs` 即可同步重编。\n",
        text,
        flags=re.MULTILINE,
    )

    def fix_rel(m: re.Match) -> str:
        label, target = m.group(1), m.group(2)
        if target.startswith(("http://", "https://", "#", "../", "GUIDE.")):
            return m.group(0)
        if target.startswith("docs/"):
            return f"[{label}]({target[5:]})"
        return f"[{label}](../{target})"

    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", fix_rel, text)
    OUT_GUIDE_MD.write_text(text, encoding="utf-8")


def preprocess_markdown(raw_md: str):
    """Extract intro summary and clean README-only sections before HTML conversion."""
    lines = raw_md.splitlines()
    out = []
    intro_lines = []
    skip_toc = False
    first_h1_removed = False
    seen_first_h2 = False

    for line in lines:
        if not first_h1_removed and line.startswith("# "):
            first_h1_removed = True
            continue
        if line.startswith("> 适用版本："):
            continue
        if "docs/GUIDE.md" in line and line.startswith("> "):
            continue
        if line.strip() == "## 目录":
            skip_toc = True
            continue
        if skip_toc:
            if line.strip() == "---":
                skip_toc = False
            continue
        if not seen_first_h2:
            if line.startswith("## "):
                seen_first_h2 = True
            else:
                if line.strip() and line.strip() != "---":
                    intro_lines.append(line)
                continue
        out.append(line)

    # Normalize markdown list quirks for python-markdown:
    # 1) Insert blank line before '-' bullets following a bold label line ending with '：'
    # 2) Normalize 2-space or 3-space nested bullets inside lists to 4-space indentation
    normalized = []
    in_code = False
    for line in out:
        if line.strip().startswith("```"):
            in_code = not in_code
            normalized.append(line)
            continue
        if not in_code:
            if (
                re.match(r"^- ", line)
                and normalized
                and re.match(r"^\*\*.*\*\*：$", normalized[-1].strip())
            ):
                normalized.append("")
            m = re.match(r"^ {2,3}([-*+] |\d+\. )(.*)$", line)
            if m:
                normalized.append("    " + m.group(1) + m.group(2))
                continue
        normalized.append(line)

    text = "\n".join(normalized).lstrip()
    text = re.sub(r"^---\s*\n+", "", text)
    intro_md = "\n".join(intro_lines).strip()
    return intro_md, text


def render_body_and_headings(intro_md: str, md_body: str):
    """Convert Markdown to HTML, assign deterministic IDs to H2/H3/H4, remap links, and extract headings."""
    intro_html = ""
    if intro_md:
        intro_html = markdown.markdown(intro_md, extensions=["sane_lists"], output_format="html")

    body_html = markdown.markdown(
        md_body,
        extensions=["tables", "fenced_code", "sane_lists"],
        output_format="html",
    )

    headings = []
    slug_to_id = {}
    used_ids = set()
    seq = 0

    def handle_heading(m: re.Match) -> str:
        nonlocal seq
        level = int(m.group(1))
        inner = m.group(2).strip()
        plain = html_lib.unescape(re.sub(r"<[^>]+>", "", inner)).strip()

        num_m = re.match(r"^(\d+(?:\.\d+)*)\b", plain)
        if num_m:
            base_id = "sec-" + num_m.group(1).replace(".", "-")
        else:
            seq += 1
            base_id = f"sec-h{level}-{seq}"

        hid = base_id
        suffix = 2
        while hid in used_ids:
            hid = f"{base_id}-{suffix}"
            suffix += 1
        used_ids.add(hid)

        slug_to_id[github_slug(plain)] = hid
        headings.append({"level": level, "id": hid, "text": plain, "html": inner})
        return f'<h{level} id="{hid}" class="doc-heading level-{level}">{inner}</h{level}>'

    body_html = re.sub(r"<h([2-4])>(.*?)</h\1>", handle_heading, body_html, flags=re.DOTALL)

    # Remap internal anchor links and convert relative repo file links to clean inline code pills
    def rewrite_link(m: re.Match) -> str:
        href = m.group(1).strip()
        label = m.group(2)
        if href.startswith("#"):
            target_slug = href[1:].lower()
            mapped = slug_to_id.get(target_slug)
            if mapped:
                return f'<a href="#{mapped}" class="internal-ref">{label}</a>'
            for sl, hid in slug_to_id.items():
                if sl.startswith(target_slug[:8]):
                    return f'<a href="#{hid}" class="internal-ref">{label}</a>'
            return f'<a href="{href}" class="internal-ref">{label}</a>'
        if href.startswith(("http://", "https://")):
            return f'<a href="{href}" target="_blank" rel="noopener noreferrer">{label}</a>'
        plain_label = re.sub(r"<[^>]+>", "", label)
        return f'<code class="file-ref">{plain_label}</code>'

    body_html = re.sub(r'<a href="([^"]+)">(.*?)</a>', rewrite_link, body_html, flags=re.DOTALL)

    # Replace ASCII architecture topology block with crisp vector SVG diagram
    body_html = re.sub(
        r'<pre><code class="language-text">\+---+ 被管 Linux 主机.*?</code></pre>',
        ARCH_SVG.strip(),
        body_html,
        count=1,
        flags=re.DOTALL,
    )

    # Wrap tables in responsive container
    body_html = re.sub(
        r"(<table>.*?</table>)",
        r'<div class="table-wrap">\1</div>',
        body_html,
        flags=re.DOTALL,
    )

    # Style key badges inside table cells for readability
    badge_map = {
        "CRITICAL": "badge-critical",
        "HIGH": "badge-high",
        "MEDIUM": "badge-medium",
        "LOW": "badge-low",
        "KILL": "badge-kill",
        "ALERT": "badge-alert",
    }
    for word, cls in badge_map.items():
        body_html = body_html.replace(
            f"<td><code>{word}</code></td>",
            f'<td><span class="badge {cls}">{word}</span></td>',
        )

    # Prevent short identifiers/types in table cells from breaking mid-word (e.g. string, []string, all-in-one)
    body_html = re.sub(
        r"<td><code>([a-zA-Z0-9_.\[\]-]{1,26})</code></td>",
        r'<td class="nowrap-cell"><code>\1</code></td>',
        body_html,
    )

    # Wrap each H2 chapter block in a <section class="chapter"> for clean pagination
    parts = re.split(r'(?=<h2 id=")', body_html)
    wrapped_parts = []
    for p in parts:
        p = p.strip()
        if not p:
            continue
        # Remove trailing <hr /> at end of previous chapter since chapter headings carry visual dividers
        p = re.sub(r"\s*<hr\s*/?>\s*$", "", p)
        if p.startswith('<h2 id="'):
            wrapped_parts.append(f'<section class="chapter">\n{p}\n</section>')
        else:
            wrapped_parts.append(p)
    body_html = "\n".join(wrapped_parts)

    return intro_html, body_html, headings


def build_sidebar_toc(headings) -> str:
    items = []
    for h in headings:
        lvl = h["level"]
        text_esc = html_lib.escape(h["text"])
        items.append(
            f'<li class="nav-item nav-l{lvl}" data-title="{text_esc.lower()}">'
            f'<a href="#{h["id"]}" data-target="{h["id"]}" title="{text_esc}">{text_esc}</a>'
            f"</li>"
        )
    return "\n".join(items)


def build_inpage_toc(headings, page_map=None) -> str:
    """Build clickable hierarchical TOC; when page_map is provided (PDF), render dotted leaders + exact page numbers."""
    rows = []
    for h in headings:
        if h["level"] > 3:
            continue
        lvl = h["level"]
        text_esc = html_lib.escape(h["text"])
        pno = page_map.get(h["text"]) if page_map else None
        if page_map is not None:
            pno_str = str(pno) if pno else ""
            rows.append(
                f'<li class="toc-row toc-l{lvl}">'
                f'<a href="#{h["id"]}" class="toc-link">'
                f'<span class="toc-title">{text_esc}</span>'
                f'<span class="toc-dots" aria-hidden="true"></span>'
                f'<span class="toc-page">{pno_str}</span>'
                f"</a></li>"
            )
        else:
            rows.append(
                f'<li class="toc-row toc-l{lvl}">'
                f'<a href="#{h["id"]}" class="toc-link">'
                f'<span class="toc-title">{text_esc}</span>'
                f"</a></li>"
            )
    return "\n".join(rows)


CSS_COMMON = r"""
:root {
  --ink: #0f172a;
  --ink-soft: #334155;
  --ink-muted: #64748b;
  --accent: #1d4ed8;
  --accent-dark: #1e3a8a;
  --accent-soft: #eff6ff;
  --border: #e2e8f0;
  --border-strong: #cbd5e1;
  --bg: #f8fafc;
  --card: #ffffff;
  --code-bg: #0f172a;
  --code-ink: #e2e8f0;
  --inline-code-bg: #f1f5f9;
  --inline-code-ink: #0f172a;
  --sidebar-w: 296px;
  --font-sans: "Noto Sans CJK SC", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --font-mono: "Noto Sans Mono CJK SC", "Sarasa Term SC Nerd", "WenQuanYi Micro Hei Mono", "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}

* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0;
  font-family: var(--font-sans);
  color: var(--ink);
  background: var(--bg);
  font-size: 14.5px;
  line-height: 1.72;
  -webkit-font-smoothing: antialiased;
}

/* ==================== Web Interactive Layout ==================== */
.layout {
  display: flex;
  min-height: 100vh;
}

.sidebar {
  position: fixed;
  top: 0;
  left: 0;
  bottom: 0;
  width: var(--sidebar-w);
  background: #0f172a;
  color: #e2e8f0;
  display: flex;
  flex-direction: column;
  border-right: 1px solid #1e293b;
  z-index: 40;
  transition: transform 0.22s ease;
}

.sidebar-brand {
  padding: 18px 18px 14px;
  border-bottom: 1px solid #1e293b;
  background: linear-gradient(135deg, #0f172a 0%, #172554 100%);
}
.sidebar-brand .brand-title {
  font-size: 14.5px;
  font-weight: 700;
  color: #ffffff;
  letter-spacing: 0.2px;
}
.sidebar-brand .brand-meta {
  margin-top: 4px;
  font-size: 11.5px;
  color: #93c5fd;
  display: flex;
  align-items: center;
  gap: 8px;
}
.sidebar-brand .ver-pill {
  background: rgba(59, 130, 246, 0.25);
  border: 1px solid rgba(96, 165, 250, 0.45);
  color: #dbeafe;
  padding: 1px 7px;
  border-radius: 999px;
  font-size: 10.5px;
  font-weight: 600;
}

.sidebar-search {
  padding: 12px 14px 10px;
  border-bottom: 1px solid #1e293b;
}
.sidebar-search input {
  width: 100%;
  padding: 7px 10px;
  border-radius: 6px;
  border: 1px solid #334155;
  background: #1e293b;
  color: #f8fafc;
  font-size: 12.5px;
  font-family: var(--font-sans);
  outline: none;
}
.sidebar-search input:focus {
  border-color: #60a5fa;
  box-shadow: 0 0 0 2px rgba(59, 130, 246, 0.25);
}
.sidebar-search input::placeholder { color: #94a3b8; }

.sidebar-nav {
  flex: 1;
  overflow-y: auto;
  padding: 10px 10px 24px;
}
.sidebar-nav::-webkit-scrollbar { width: 6px; }
.sidebar-nav::-webkit-scrollbar-thumb { background: #334155; border-radius: 3px; }

.nav-list {
  list-style: none;
  margin: 0;
  padding: 0;
}
.nav-item a {
  display: block;
  text-decoration: none;
  color: #cbd5e1;
  padding: 5px 10px;
  border-radius: 6px;
  font-size: 12.5px;
  line-height: 1.45;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  border-left: 2px solid transparent;
  transition: background 0.14s, color 0.14s;
}
.nav-item a:hover {
  background: rgba(148, 163, 184, 0.14);
  color: #ffffff;
}
.nav-item a.active {
  background: rgba(59, 130, 246, 0.2);
  color: #ffffff;
  border-left-color: #60a5fa;
  font-weight: 600;
}
.nav-l2 { margin-top: 6px; }
.nav-l2 a { font-weight: 600; color: #f1f5f9; font-size: 13px; }
.nav-l3 a { padding-left: 22px; font-size: 12px; color: #94a3b8; }
.nav-l4 a { padding-left: 34px; font-size: 11.5px; color: #64748b; }

.sidebar-footer {
  padding: 10px 14px;
  border-top: 1px solid #1e293b;
  display: flex;
  gap: 8px;
}
.sidebar-btn {
  flex: 1;
  padding: 6px 8px;
  border-radius: 6px;
  border: 1px solid #334155;
  background: #1e293b;
  color: #e2e8f0;
  font-size: 12px;
  cursor: pointer;
  font-family: var(--font-sans);
  text-align: center;
  text-decoration: none;
}
.sidebar-btn:hover { background: #334155; color: #ffffff; }

.mobile-bar {
  display: none;
  position: sticky;
  top: 0;
  z-index: 30;
  background: #0f172a;
  color: #fff;
  padding: 10px 16px;
  align-items: center;
  justify-content: space-between;
}
.mobile-toggle {
  background: #1e293b;
  color: #fff;
  border: 1px solid #334155;
  border-radius: 6px;
  padding: 5px 10px;
  font-size: 13px;
  cursor: pointer;
}

.main-wrap {
  margin-left: var(--sidebar-w);
  flex: 1;
  padding: 28px 36px 64px;
  min-width: 0;
}

.doc-container {
  max-width: 980px;
  margin: 0 auto;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 12px;
  box-shadow: 0 4px 20px rgba(15, 23, 42, 0.04);
  overflow: hidden;
}

/* ==================== Hero Header ==================== */
.doc-hero {
  background: linear-gradient(135deg, #0f172a 0%, #1e3a5f 58%, #1d4ed8 100%);
  color: #ffffff;
  padding: 34px 42px 28px;
  border-bottom: 3px solid #2563eb;
}
.hero-kicker {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 12px;
  font-weight: 600;
  letter-spacing: 0.4px;
  color: #bfdbfe;
  margin-bottom: 8px;
}
.hero-kicker .pill {
  background: rgba(255, 255, 255, 0.14);
  border: 1px solid rgba(255, 255, 255, 0.25);
  padding: 2px 9px;
  border-radius: 999px;
  color: #ffffff;
}
.doc-hero h1 {
  margin: 0 0 8px;
  font-size: 25px;
  line-height: 1.32;
  font-weight: 700;
  color: #ffffff;
  border: none;
  padding: 0;
}
.hero-sub {
  margin: 0 0 14px;
  font-size: 13.5px;
  color: #dbeafe;
  line-height: 1.58;
}
.hero-intro {
  margin: 0 0 16px;
  padding: 10px 14px;
  border-radius: 6px;
  background: rgba(15, 23, 42, 0.28);
  border: 1px solid rgba(191, 219, 254, 0.22);
  font-size: 12.8px;
  color: #e2e8f0;
  line-height: 1.62;
}
.hero-intro p { margin: 0; color: #e2e8f0; }
.hero-intro strong { color: #ffffff; }
.hero-intro code {
  background: rgba(255, 255, 255, 0.14);
  color: #ffffff;
  border: none;
  padding: 1px 5px;
  border-radius: 3px;
  font-family: var(--font-mono);
  font-size: 0.9em;
}
.hero-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 7px;
}
.hero-tag {
  background: rgba(15, 23, 42, 0.36);
  border: 1px solid rgba(191, 219, 254, 0.28);
  color: #eff6ff;
  font-size: 11.5px;
  padding: 2.5px 9px;
  border-radius: 6px;
}

/* ==================== In-Page TOC Card ==================== */
.toc-card {
  margin: 24px 42px 8px;
  padding: 18px 22px 16px;
  background: #f8fafc;
  border: 1px solid var(--border);
  border-left: 4px solid var(--accent);
  border-radius: 8px;
}
.toc-card-title {
  margin: 0 0 10px;
  font-size: 15.5px;
  font-weight: 700;
  color: var(--ink);
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.toc-card-title span.toc-hint {
  font-size: 11.5px;
  font-weight: 400;
  color: var(--ink-muted);
}
.toc-grid {
  list-style: none;
  margin: 0;
  padding: 0;
  column-count: 2;
  column-gap: 28px;
}
.toc-row {
  break-inside: avoid;
  margin: 2px 0;
}
.toc-link {
  display: flex;
  align-items: baseline;
  gap: 6px;
  text-decoration: none;
  color: var(--ink-soft);
  padding: 2px 4px;
  border-radius: 4px;
}
.toc-link:hover {
  background: var(--accent-soft);
  color: var(--accent);
}
.toc-l2 { margin-top: 7px; }
.toc-l2:first-child { margin-top: 0; }
.toc-l2 .toc-title {
  font-weight: 700;
  color: var(--ink);
  font-size: 13px;
}
.toc-l3 .toc-link { padding-left: 16px; }
.toc-l3 .toc-title {
  font-size: 12.2px;
  color: var(--ink-soft);
}
.toc-dots {
  flex: 1;
  border-bottom: 1px dotted #cbd5e1;
  min-width: 14px;
  transform: translateY(-3px);
}
.toc-page {
  font-family: var(--font-mono);
  font-size: 11.5px;
  font-weight: 600;
  color: var(--accent-dark);
  min-width: 22px;
  text-align: right;
}

/* ==================== Document Body ==================== */
.doc-body {
  padding: 12px 42px 44px;
}

.chapter {
  margin-top: 26px;
}
.chapter:first-child {
  margin-top: 8px;
}

.doc-body h2 {
  margin: 0 0 14px;
  padding: 2px 0 8px 12px;
  font-size: 20px;
  line-height: 1.35;
  color: var(--ink);
  border-bottom: 2px solid var(--border);
  border-left: 4px solid var(--accent);
  scroll-margin-top: 20px;
}
.doc-body h3 {
  margin: 22px 0 10px;
  font-size: 16px;
  line-height: 1.4;
  color: var(--accent-dark);
  scroll-margin-top: 20px;
}
.doc-body h4 {
  margin: 16px 0 8px;
  font-size: 14.5px;
  color: var(--ink);
  scroll-margin-top: 20px;
}

.doc-body p { margin: 8px 0 12px; color: var(--ink-soft); }
.doc-body ul, .doc-body ol { margin: 6px 0 12px; padding-left: 22px; color: var(--ink-soft); }
.doc-body ul ul, .doc-body ol ul { margin: 4px 0 6px; padding-left: 20px; }
.doc-body li { margin: 4px 0; }
.doc-body strong { color: var(--ink); }
.doc-body hr { border: 0; border-top: 1px solid var(--border); margin: 22px 0; }

.doc-body a.internal-ref {
  color: var(--accent);
  text-decoration: none;
  border-bottom: 1px dashed rgba(29, 78, 216, 0.45);
}
.doc-body a.internal-ref:hover { border-bottom-style: solid; }

.doc-body blockquote {
  margin: 14px 0;
  padding: 10px 16px;
  background: var(--accent-soft);
  border-left: 4px solid var(--accent);
  border-radius: 0 6px 6px 0;
  color: #1e3a8a;
  font-size: 13.5px;
}
.doc-body blockquote p { margin: 2px 0; color: #1e3a8a; }

.doc-body code {
  font-family: var(--font-mono);
  font-size: 0.88em;
  background: var(--inline-code-bg);
  color: var(--inline-code-ink);
  padding: 1.5px 5px;
  border-radius: 4px;
  border: 1px solid #e2e8f0;
  overflow-wrap: break-word;
  word-break: normal;
}
.doc-body code.file-ref {
  background: #eff6ff;
  color: #1e40af;
  border-color: #bfdbfe;
}

.arch-svg-wrap {
  margin: 14px 0 18px;
  padding: 8px;
  background: #ffffff;
  border: 1px solid var(--border);
  border-radius: 10px;
}
.arch-svg-wrap svg { display: block; height: auto; }

.code-block-wrap {
  position: relative;
  margin: 12px 0 16px;
}
.doc-body pre {
  margin: 12px 0 16px;
  padding: 14px 16px;
  background: var(--code-bg);
  color: var(--code-ink);
  border-radius: 8px;
  overflow-x: auto;
  font-family: var(--font-mono);
  font-size: 12.2px;
  line-height: 1.52;
  border: 1px solid #1e293b;
}
.doc-body pre code {
  background: transparent;
  color: inherit;
  border: none;
  padding: 0;
  font-size: inherit;
  word-break: normal;
}
.copy-btn {
  position: absolute;
  top: 8px;
  right: 8px;
  background: rgba(30, 41, 59, 0.88);
  color: #cbd5e1;
  border: 1px solid #475569;
  border-radius: 5px;
  padding: 3px 8px;
  font-size: 11px;
  cursor: pointer;
  font-family: var(--font-sans);
}
.copy-btn:hover { background: #334155; color: #fff; }

/* ==================== Tables ==================== */
.table-wrap {
  width: 100%;
  overflow-x: auto;
  margin: 12px 0 18px;
  border: 1px solid var(--border);
  border-radius: 8px;
}
.doc-body table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
  line-height: 1.55;
}
.doc-body thead {
  background: #f1f5f9;
}
.doc-body th {
  text-align: left;
  padding: 9px 11px;
  font-weight: 700;
  color: var(--ink);
  border-bottom: 2px solid var(--border-strong);
  white-space: nowrap;
}
.doc-body td {
  padding: 8px 11px;
  border-bottom: 1px solid var(--border);
  color: var(--ink-soft);
  vertical-align: top;
}
.doc-body td.nowrap-cell { white-space: nowrap; }
.doc-body td.nowrap-cell code { white-space: nowrap; word-break: keep-all; }
.doc-body tbody tr:nth-child(even) { background: #fafcff; }
.doc-body tbody tr:last-child td { border-bottom: none; }

/* Badges */
.badge {
  display: inline-block;
  padding: 1px 7px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  font-family: var(--font-mono);
  letter-spacing: 0.2px;
}
.badge-critical, .badge-kill { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }
.badge-high { background: #fff7ed; color: #c2410c; border: 1px solid #fed7aa; }
.badge-medium, .badge-alert { background: #fefce8; color: #a16207; border: 1px solid #fde68a; }
.badge-low { background: #f0fdf4; color: #15803d; border: 1px solid #bbf7d0; }

.doc-footer {
  padding: 18px 42px 24px;
  border-top: 1px solid var(--border);
  background: #f8fafc;
  color: var(--ink-muted);
  font-size: 12px;
  display: flex;
  justify-content: space-between;
  align-items: center;
}

@media (max-width: 1024px) {
  .mobile-bar { display: flex; }
  .sidebar { transform: translateX(-100%); }
  .sidebar.open { transform: translateX(0); }
  .main-wrap { margin-left: 0; padding: 14px; }
  .doc-hero, .doc-body, .doc-footer { padding-left: 20px; padding-right: 20px; }
  .toc-card { margin: 18px 20px 6px; padding: 14px 16px; }
  .toc-grid { column-count: 1; }
}
"""

CSS_PDF_EXTRA = r"""
/* ==================== Dedicated Print / PDF Overrides ==================== */
body.pdf-mode {
  background: #ffffff;
  font-size: 9.2pt;
  line-height: 1.54;
}
body.pdf-mode .sidebar,
body.pdf-mode .mobile-bar,
body.pdf-mode .copy-btn {
  display: none !important;
}
body.pdf-mode .main-wrap {
  margin-left: 0;
  padding: 0;
}
body.pdf-mode .doc-container {
  max-width: none;
  border: none;
  border-radius: 0;
  box-shadow: none;
  overflow: visible;
}

/* Cover Hero + Full Compact TOC fit cleanly together on Page 1 */
body.pdf-mode .doc-hero {
  padding: 18px 22px 15px;
  border-radius: 8px;
  margin-bottom: 12px;
  -webkit-print-color-adjust: exact;
  print-color-adjust: exact;
}
body.pdf-mode .hero-kicker { font-size: 8pt; margin-bottom: 5px; }
body.pdf-mode .doc-hero h1 { font-size: 16.5pt; margin-bottom: 5px; line-height: 1.28; }
body.pdf-mode .hero-sub { font-size: 8.6pt; margin-bottom: 8px; }
body.pdf-mode .hero-intro {
  margin-bottom: 9px;
  padding: 7px 10px;
  font-size: 8.1pt;
  line-height: 1.48;
  -webkit-print-color-adjust: exact;
  print-color-adjust: exact;
}
body.pdf-mode .hero-tag { font-size: 7.5pt; padding: 1.5px 7px; }

body.pdf-mode .toc-card {
  margin: 0;
  padding: 11px 15px 11px;
  border-radius: 6px;
  background: #f8fafc;
  -webkit-print-color-adjust: exact;
  print-color-adjust: exact;
}
body.pdf-mode .toc-card-title { font-size: 10.5pt; margin-bottom: 6px; }
body.pdf-mode .toc-card-title span.toc-hint { font-size: 7.6pt; }
body.pdf-mode .toc-grid {
  column-count: 2;
  column-gap: 20px;
}
body.pdf-mode .toc-row { margin: 1px 0; }
body.pdf-mode .toc-link { padding: 1px 2px; gap: 4px; }
body.pdf-mode .toc-l2 { margin-top: 5px; }
body.pdf-mode .toc-l2 .toc-title { font-size: 8.3pt; }
body.pdf-mode .toc-l3 .toc-link { padding-left: 11px; }
body.pdf-mode .toc-l3 .toc-title { font-size: 7.7pt; }
body.pdf-mode .toc-page { font-size: 7.6pt; min-width: 16px; }

body.pdf-mode .pdf-body-start {
  page-break-before: always;
  break-before: page;
}

body.pdf-mode .doc-body { padding: 0; }
body.pdf-mode .chapter {
  margin-top: 0;
  page-break-before: always;
  break-before: page;
}
body.pdf-mode .chapter:first-child {
  page-break-before: auto;
  break-before: auto;
}

body.pdf-mode .doc-body h2 {
  font-size: 13.5pt;
  margin: 0 0 10px;
  padding: 2px 0 5px 9px;
  break-inside: avoid;
  page-break-inside: avoid;
  break-after: avoid;
  page-break-after: avoid;
}
body.pdf-mode .doc-body h3 {
  font-size: 10.8pt;
  margin: 13px 0 6px;
  break-inside: avoid;
  page-break-inside: avoid;
  break-after: avoid;
  page-break-after: avoid;
}
body.pdf-mode .doc-body h4 {
  font-size: 9.6pt;
  margin: 10px 0 4px;
  break-inside: avoid;
  page-break-inside: avoid;
  break-after: avoid;
  page-break-after: avoid;
}
body.pdf-mode .doc-body p { margin: 4px 0 7px; orphans: 3; widows: 3; }
body.pdf-mode .doc-body ul, body.pdf-mode .doc-body ol { margin: 4px 0 8px; padding-left: 18px; }
body.pdf-mode .doc-body ul ul, body.pdf-mode .doc-body ol ul { margin: 2px 0 4px; padding-left: 16px; }
body.pdf-mode .doc-body li { margin: 2px 0; }
body.pdf-mode .doc-body hr { display: none; }

body.pdf-mode .doc-body blockquote {
  padding: 7px 11px;
  font-size: 8.6pt;
  break-inside: avoid;
  page-break-inside: avoid;
  -webkit-print-color-adjust: exact;
  print-color-adjust: exact;
}

body.pdf-mode .arch-svg-wrap {
  margin: 8px 0 12px;
  padding: 6px;
  break-inside: avoid;
  page-break-inside: avoid;
  -webkit-print-color-adjust: exact;
  print-color-adjust: exact;
}

body.pdf-mode .doc-body pre {
  padding: 8px 11px;
  font-size: 7.7pt;
  line-height: 1.42;
  white-space: pre-wrap;
  word-break: break-word;
  break-inside: avoid;
  page-break-inside: avoid;
  -webkit-print-color-adjust: exact;
  print-color-adjust: exact;
}

body.pdf-mode .table-wrap {
  overflow: visible;
  margin: 7px 0 11px;
  border-radius: 5px;
}
body.pdf-mode .doc-body table {
  font-size: 8.1pt;
  line-height: 1.42;
  table-layout: auto;
}
body.pdf-mode .doc-body thead {
  display: table-header-group;
  -webkit-print-color-adjust: exact;
  print-color-adjust: exact;
}
body.pdf-mode .doc-body tr {
  break-inside: avoid;
  page-break-inside: avoid;
}
body.pdf-mode .doc-body th {
  padding: 5.5px 7px;
  white-space: normal;
}
body.pdf-mode .doc-body td {
  padding: 5px 7px;
  overflow-wrap: break-word;
  word-break: normal;
}
body.pdf-mode .doc-body code {
  font-size: 0.86em;
  padding: 1px 3.5px;
}
body.pdf-mode .badge {
  font-size: 7.4pt;
  padding: 0.5px 5px;
  -webkit-print-color-adjust: exact;
  print-color-adjust: exact;
}
body.pdf-mode .doc-footer {
  margin-top: 16px;
  padding: 9px 14px;
  font-size: 7.8pt;
  border-radius: 5px;
}
"""

JS_INTERACTIVE = r"""
(function () {
  // 1. Add copy buttons to code blocks
  document.querySelectorAll('.doc-body pre').forEach(function (pre) {
    var wrap = document.createElement('div');
    wrap.className = 'code-block-wrap';
    pre.parentNode.insertBefore(wrap, pre);
    wrap.appendChild(pre);

    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'copy-btn';
    btn.textContent = '复制';
    btn.addEventListener('click', function () {
      var text = pre.innerText || pre.textContent || '';
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          btn.textContent = '已复制';
          setTimeout(function () { btn.textContent = '复制'; }, 1500);
        });
      }
    });
    wrap.appendChild(btn);
  });

  // 2. Sidebar search filter
  var searchInput = document.getElementById('tocSearch');
  var navItems = Array.prototype.slice.call(document.querySelectorAll('.nav-item'));
  if (searchInput) {
    searchInput.addEventListener('input', function () {
      var q = searchInput.value.trim().toLowerCase();
      navItems.forEach(function (li) {
        var title = li.getAttribute('data-title') || '';
        li.style.display = (!q || title.indexOf(q) !== -1) ? '' : 'none';
      });
    });
  }

  // 3. Mobile drawer toggle
  var sidebar = document.getElementById('sidebar');
  var toggleBtn = document.getElementById('mobileToggle');
  if (toggleBtn && sidebar) {
    toggleBtn.addEventListener('click', function () {
      sidebar.classList.toggle('open');
    });
    sidebar.querySelectorAll('a').forEach(function (a) {
      a.addEventListener('click', function () {
        sidebar.classList.remove('open');
      });
    });
  }

  // 4. ScrollSpy active chapter highlight
  var headings = Array.prototype.slice.call(document.querySelectorAll('.doc-heading'));
  var linkById = {};
  document.querySelectorAll('.nav-item a').forEach(function (a) {
    linkById[a.getAttribute('data-target')] = a;
  });
  var activeId = null;
  function updateActive() {
    var scrollPos = window.scrollY + 80;
    var current = headings[0] ? headings[0].id : null;
    for (var i = 0; i < headings.length; i++) {
      if (headings[i].offsetTop <= scrollPos) {
        current = headings[i].id;
      } else {
        break;
      }
    }
    if (current && current !== activeId) {
      if (activeId && linkById[activeId]) {
        linkById[activeId].classList.remove('active');
      }
      activeId = current;
      if (linkById[activeId]) {
        linkById[activeId].classList.add('active');
        linkById[activeId].scrollIntoView({ block: 'nearest' });
      }
    }
  }
  window.addEventListener('scroll', updateActive, { passive: true });
  updateActive();
})();
"""


def render_html_document(intro_html: str, body_html: str, headings, *, pdf_mode: bool = False, page_map=None) -> str:
    today = datetime.date.today().strftime("%Y-%m-%d")
    sidebar_html = "" if pdf_mode else build_sidebar_toc(headings)
    inpage_toc_html = build_inpage_toc(headings, page_map=page_map)
    body_cls = ' class="pdf-mode"' if pdf_mode else ""
    extra_css = CSS_PDF_EXTRA if pdf_mode else ""
    toc_hint = "点击跳转对应章节 · PDF 左侧大纲栏提供可折叠书签树" if pdf_mode else "点击任意章节快速跳转，左侧导航栏支持关键词检索与实时定位"
    script_tag = "" if pdf_mode else f"<script>{JS_INTERACTIVE}</script>"
    intro_block = f'<div class="hero-intro">{intro_html}</div>' if intro_html else ""
    sidebar_section = "" if pdf_mode else f"""
<aside class="sidebar" id="sidebar" aria-label="章节索引">
  <div class="sidebar-brand">
    <div class="brand-title">op-audit 文档手册</div>
    <div class="brand-meta">
      <span class="ver-pill">{DOC_VERSION}</span>
      <span>章节索引导航</span>
    </div>
  </div>
  <div class="sidebar-search">
    <input id="tocSearch" type="search" placeholder="筛选章节标题..." autocomplete="off">
  </div>
  <nav class="sidebar-nav">
    <ul class="nav-list">
{sidebar_html}
    </ul>
  </nav>
  <div class="sidebar-footer">
    <a class="sidebar-btn" href="#top">回到顶部</a>
    <button type="button" class="sidebar-btn" onclick="window.print()">打印 / PDF</button>
  </div>
</aside>
<div class="mobile-bar">
  <strong>op-audit ({DOC_VERSION})</strong>
  <button type="button" class="mobile-toggle" id="mobileToggle">☰ 章节索引</button>
</div>
"""

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html_lib.escape(DOC_TITLE)}</title>
<style>
{CSS_COMMON}
{extra_css}
@media print {{
{CSS_PDF_EXTRA.replace("body.pdf-mode", "body")}
}}
</style>
</head>
<body{body_cls} id="top">
<div class="layout">
{sidebar_section}
  <main class="main-wrap">
    <article class="doc-container">
      <header class="doc-hero">
        <div class="hero-kicker">
          <span class="pill">{DOC_VERSION}</span>
          <span>更新日期：{today}</span>
        </div>
        <h1>{html_lib.escape(DOC_TITLE)}</h1>
        <p class="hero-sub">{html_lib.escape(DOC_SUBTITLE)}</p>
        {intro_block}
        <div class="hero-tags">
          <span class="hero-tag">eBPF CO-RE + BPF LSM</span>
          <span class="hero-tag">VFS 内核对象防护</span>
          <span class="hero-tag">无侵入 PTY 录像 (.cast.gz)</span>
          <span class="hero-tag">1 Server + N Agents 多机汇总</span>
          <span class="hero-tag">Go + SQLite + React 单二进制</span>
          <span class="hero-tag">-c 配置文件 &amp; systemd</span>
        </div>
      </header>

      <section class="toc-card" aria-label="章节目录">
        <div class="toc-card-title">
          <span>章节索引（目录）</span>
          <span class="toc-hint">{toc_hint}</span>
        </div>
        <ul class="toc-grid">
{inpage_toc_html}
        </ul>
      </section>

      <div class="doc-body pdf-body-start">
{body_html}
      </div>

      <footer class="doc-footer">
        <span>OpAudit 运维审计系统 ({DOC_VERSION})</span>
        <span>文档生成日期：{today}</span>
      </footer>
    </article>
  </main>
</div>
{script_tag}
</body>
</html>
"""


def chrome_print_to_pdf(html_path: Path, pdf_path: Path) -> None:
    """Render HTML to A4 PDF via headless Chrome CDP pipe with native PDF outline bookmarks and header/footer."""
    with tempfile.TemporaryDirectory(prefix="ebpf-doc-chrome-", ignore_cleanup_errors=True) as prof_dir:
        c2p_r, c2p_w = os.pipe()
        p2c_r, p2c_w = os.pipe()
        r_fd = fcntl.fcntl(p2c_r, fcntl.F_DUPFD, 20)
        w_fd = fcntl.fcntl(c2p_w, fcntl.F_DUPFD, 21)
        os.close(p2c_r)
        os.close(c2p_w)
        os.set_inheritable(r_fd, True)
        os.set_inheritable(w_fd, True)

        chrome_cmd = (
            f'exec google-chrome --headless=new --disable-gpu --no-sandbox '
            f'--disable-dev-shm-usage --font-render-hinting=none '
            f'--user-data-dir="{prof_dir}" --remote-debugging-pipe about:blank '
            f'3<&{r_fd} 4>&{w_fd} {r_fd}<&- {w_fd}>&-'
        )
        proc = subprocess.Popen(
            ["bash", "-c", chrome_cmd],
            pass_fds=(r_fd, w_fd),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        os.close(r_fd)
        os.close(w_fd)

        req_id = 0
        buf = b""

        def recv_msg():
            nonlocal buf
            while b"\0" not in buf:
                chunk = os.read(c2p_r, 65536)
                if not chunk:
                    err_txt = proc.stderr.read().decode(errors="replace")
                    raise EOFError(f"Chrome CDP pipe closed unexpectedly: {err_txt}")
                buf += chunk
            msg, buf = buf.split(b"\0", 1)
            return json.loads(msg.decode("utf-8"))

        def send(method: str, params=None, session_id=None):
            nonlocal req_id
            req_id += 1
            payload = {"id": req_id, "method": method, "params": params or {}}
            if session_id:
                payload["sessionId"] = session_id
            os.write(p2c_w, json.dumps(payload).encode("utf-8") + b"\0")
            while True:
                m = recv_msg()
                if m.get("id") == req_id:
                    if "error" in m:
                        raise RuntimeError(f"CDP {method} failed: {m['error']}")
                    return m.get("result", {})

        header_tpl = (
            '<div style="width:100%;font-family:\'Noto Sans CJK SC\',sans-serif;font-size:7.5px;'
            'color:#64748b;padding:0 36px 4px;border-bottom:0.5px solid #cbd5e1;'
            'display:flex;justify-content:space-between;align-items:center;">'
            f'<span>{html_lib.escape(DOC_SHORT_TITLE)}</span>'
            '<span>使用、部署、配置与规则参考手册</span>'
            '</div>'
        )
        footer_tpl = (
            '<div style="width:100%;font-family:\'Noto Sans CJK SC\',sans-serif;font-size:7.5px;'
            'color:#64748b;padding:4px 36px 0;border-top:0.5px solid #cbd5e1;'
            'display:flex;justify-content:space-between;align-items:center;">'
            '<span>op-audit 技术文档</span>'
            '<span>第 <span class="pageNumber"></span> 页 / 共 <span class="totalPages"></span> 页</span>'
            '</div>'
        )

        try:
            targets = send("Target.getTargets")["targetInfos"]
            page = next(t for t in targets if t["type"] == "page")
            sid = send(
                "Target.attachToTarget",
                {"targetId": page["targetId"], "flatten": True},
            )["sessionId"]
            send("Page.enable", session_id=sid)
            send("Page.navigate", {"url": html_path.resolve().as_uri()}, session_id=sid)
            while True:
                m = recv_msg()
                if m.get("method") == "Page.loadEventFired":
                    break

            res = send(
                "Page.printToPDF",
                {
                    "printBackground": True,
                    "paperWidth": 8.27,   # A4 width (210mm)
                    "paperHeight": 11.69, # A4 height (297mm)
                    "marginTop": 0.66,
                    "marginBottom": 0.66,
                    "marginLeft": 0.50,
                    "marginRight": 0.50,
                    "displayHeaderFooter": True,
                    "headerTemplate": header_tpl,
                    "footerTemplate": footer_tpl,
                    "generateDocumentOutline": True,
                    "generateTaggedPDF": True,
                },
                session_id=sid,
            )
            pdf_path.write_bytes(base64.b64decode(res["data"]))
            try:
                send("Browser.close")
            except Exception:
                pass
        finally:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            os.close(c2p_r)
            os.close(p2c_w)


def extract_outline_pages(pdf_path: Path, headings) -> dict:
    """Parse `mutool show <pdf> outline` in exact heading order to get page number for every heading."""
    out = subprocess.check_output(["mutool", "show", str(pdf_path), "outline"], text=True)
    entries = []
    for line in out.splitlines():
        m = re.search(r'"((?:[^"\\]|\\.)*)"\s+#page=(\d+)', line)
        if not m:
            continue
        title = m.group(1).replace(r'\"', '"').replace(r"\\", "\\")
        pno = int(m.group(2))
        entries.append((title, pno))

    page_map = {}
    # Exact positional alignment when H1 + headings count matches Chrome outline entries
    if len(entries) == len(headings) + 1:
        for idx, h in enumerate(headings):
            page_map[h["text"]] = entries[idx + 1][1]
        return page_map

    # Fallback: match by exact title or leading section number (e.g. "7.5 ")
    by_num = {}
    for title, pno in entries:
        page_map.setdefault(title, pno)
        nm = re.match(r"^(\d+(?:\.\d+)*)\b", title)
        if nm:
            by_num.setdefault(nm.group(1), pno)
    for h in headings:
        if h["text"] not in page_map:
            nm = re.match(r"^(\d+(?:\.\d+)*)\b", h["text"])
            if nm and nm.group(1) in by_num:
                page_map[h["text"]] = by_num[nm.group(1)]
    return page_map


def sanitize_pdf_outline_titles(src_pdf: Path, dst_pdf: Path, expected_titles: list) -> None:
    """Fix any Chrome Blink fragmented-heading duplicate titles inside PDF /Outlines via qpdf JSON without touching links or pages."""
    raw = subprocess.check_output(["qpdf", "--json", str(src_pdf)], text=True)
    data = json.loads(raw)
    objs = data["qpdf"][1]

    trailer = objs.get("trailer", {}).get("value", {})
    root_ref = trailer.get("/Root")
    if not root_ref:
        dst_pdf.write_bytes(src_pdf.read_bytes())
        return
    root_obj = objs.get(f"obj:{root_ref}", {}).get("value", {})
    outlines_ref = root_obj.get("/Outlines")
    if not outlines_ref:
        dst_pdf.write_bytes(src_pdf.read_bytes())
        return

    # Depth-first traversal of PDF Outline tree
    ordered_keys = []

    def walk(ref: str):
        cur = ref
        seen = set()
        while cur and cur not in seen:
            seen.add(cur)
            key = f"obj:{cur}"
            val = objs.get(key, {}).get("value", {})
            if isinstance(val, dict) and "/Title" in val:
                ordered_keys.append(key)
            if isinstance(val, dict) and "/First" in val:
                walk(val["/First"])
            cur = val.get("/Next") if isinstance(val, dict) else None

    outlines_val = objs.get(f"obj:{outlines_ref}", {}).get("value", {})
    if isinstance(outlines_val, dict) and "/First" in outlines_val:
        walk(outlines_val["/First"])

    if len(ordered_keys) != len(expected_titles):
        dst_pdf.write_bytes(src_pdf.read_bytes())
        return

    patch_objs = {}
    fixed = 0
    for key, clean_title in zip(ordered_keys, expected_titles):
        val = objs[key]["value"]
        want = "u:" + clean_title
        if val.get("/Title") != want:
            new_val = dict(val)
            new_val["/Title"] = want
            patch_objs[key] = {"value": new_val}
            fixed += 1

    if fixed == 0:
        dst_pdf.write_bytes(src_pdf.read_bytes())
        return

    patch_doc = {"version": data.get("version", 2), "qpdf": [{"jsonversion": 2}, patch_objs]}
    patch_file = src_pdf.parent / "outline_patch.json"
    patch_file.write_text(json.dumps(patch_doc, ensure_ascii=False), encoding="utf-8")
    subprocess.check_call(
        ["qpdf", str(src_pdf), f"--update-from-json={patch_file}", str(dst_pdf)],
        stdout=subprocess.DEVNULL,
    )
    print(f"[OK] Sanitized {fixed} fragmented PDF outline bookmark title(s) via qpdf")


def main() -> int:
    if not SRC_MD.exists():
        print(f"Error: source markdown not found: {SRC_MD}", file=sys.stderr)
        return 1

    raw_md = SRC_MD.read_text(encoding="utf-8")
    sync_guide_md(raw_md)
    print(f"[OK] Synced {OUT_GUIDE_MD}")

    intro_md, md_body = preprocess_markdown(raw_md)
    intro_html, body_html, headings = render_body_and_headings(intro_md, md_body)

    # 1. Write standalone interactive HTML
    html_doc = render_html_document(intro_html, body_html, headings, pdf_mode=False)
    OUT_HTML.write_text(html_doc, encoding="utf-8")
    print(f"[OK] Generated {OUT_HTML} ({OUT_HTML.stat().st_size:,} bytes, {len(headings)} indexed headings)")

    # 2. Build PDF with 2-pass verified TOC page numbers + native sanitized PDF outline bookmarks
    with tempfile.TemporaryDirectory(prefix="ebpf-doc-build-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        tmp_html = tmp_path / "print.html"
        tmp_pdf = tmp_path / "raw.pdf"
        clean_pdf = tmp_path / "clean.pdf"
        page_map = {h["text"]: 0 for h in headings}

        for pass_no in (1, 2, 3):
            print_html = render_html_document(
                intro_html, body_html, headings, pdf_mode=True, page_map=page_map
            )
            tmp_html.write_text(print_html, encoding="utf-8")
            chrome_print_to_pdf(tmp_html, tmp_pdf)
            new_map = extract_outline_pages(tmp_pdf, headings)
            print(f"[PASS {pass_no}] Rendered PDF outline entries: {len(new_map)}")
            if pass_no >= 2 and new_map == page_map:
                break
            page_map = new_map

        missing = [h["text"] for h in headings if h["level"] <= 3 and not page_map.get(h["text"])]
        if missing:
            print(f"[WARN] Headings missing TOC page numbers: {missing}", file=sys.stderr)

        expected_titles = [DOC_TITLE] + [h["text"] for h in headings]
        sanitize_pdf_outline_titles(tmp_pdf, clean_pdf, expected_titles)
        OUT_PDF.write_bytes(clean_pdf.read_bytes())

    print(f"[OK] Generated {OUT_PDF} ({OUT_PDF.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
