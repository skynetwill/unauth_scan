"""报告生成:逐条证据链(预期→初筛→AI→复核→复现命令),Markdown 输出。"""
from __future__ import annotations

import time
from typing import Dict, List, Optional

from .config import ScanConfig
from .models import Candidate, Endpoint
from .screening import ScreeningResult
from .verifier import CONFIRMED, INCONCLUSIVE, REFUTED, Verdict


def _snap_lines(snap, label: str) -> List[str]:
    if snap is None:
        return [f"- {label}:无"]
    lines = [f"- {label}:HTTP {snap.status} · {snap.content_type or '-'} · {snap.body_len}B"]
    if snap.location:
        lines.append(f"  - 跳转:`{snap.location}`")
    if snap.body_excerpt:
        excerpt = snap.body_excerpt[:300].replace("\n", " ")
        lines.append(f"  - 摘要:`{excerpt}`")
    return lines


def build_report(cfg: ScanConfig, endpoints: List[Endpoint], sr: ScreeningResult,
                 verdicts: List[Verdict], ai_verdicts: Optional[Dict] = None,
                 ai_mode: str = "未配置(Mock 直通)",
                 sensitive_files: Optional[List] = None) -> str:
    by_id = {e.id: e for e in endpoints}
    cand_by_id = {c.endpoint.id: c for c in sr.candidates}
    v_by_id = {v.endpoint_id: v for v in verdicts}
    ai_verdicts = ai_verdicts or {}

    confirmed = [v for v in verdicts if v.status == CONFIRMED]
    refuted = [v for v in verdicts if v.status == REFUTED]
    inconclusive = [v for v in verdicts if v.status == INCONCLUSIVE]

    L = [
        "# 未授权接口访问检测报告",
        "",
        f"- 目标:`{cfg.base_url}`",
        f"- 时间:{time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- 接口总数:{len(endpoints)} | 初筛候选:{len(sr.candidates)} | "
        f"**确认漏洞:{len(confirmed)}** | 复核否决:{len(refuted)} | 存疑:{len(inconclusive)}",
        f"- 流程:规则初筛 → AI 研判({ai_mode}) → 独立复核",        "",
    ]

    # 一、确认漏洞
    L += ["## 一、确认的未授权访问漏洞", ""]
    if not confirmed:
        L += ["(无)", ""]
    for i, v in enumerate(confirmed, 1):
        c = cand_by_id.get(v.endpoint_id)
        ep = by_id.get(v.endpoint_id)
        L += [f"### V{i} `{v.endpoint_id}`", ""]
        L += [f"- 预期访问:需要登录(protected){(' — ' + ep.note) if ep and ep.note else ''}"]
        if c:
            L += [f"- 初筛:{','.join(c.reasons)}(相似度 {c.similarity:.2f})"]
        ai = ai_verdicts.get(v.endpoint_id)
        if ai:
            L += [f"- AI 研判({ai.provider}):{ai.conclusion} · 置信 {ai.confidence:.2f}"
                  f"{(' — ' + ai.evidence[:80]) if ai.evidence else ''}"]
        L += [f"- 复核:{v.reason}"]
        L += [f"- 复现(任何人可独立执行):`{v.curl}`"]
        L += _snap_lines(v.fresh_anon, "复核·匿名响应")
        L += [""]

    # 一之二、敏感文件暴露
    if sensitive_files:
        L += ["## 一(附)、敏感文件暴露(匿名可读)", "",
              "| 文件 | 大小 | 说明 | 摘要 |", "|---|---|---|---|"]
        L += [f"| `{f['path']}` | {f['size']}B | {f['reason']} | `{f['excerpt'][:50]}` |"
              for f in sensitive_files]
        L += [""]

    # 二、复核否决
    L += ["## 二、复核否决(初筛候选被独立复测排除)", "",
          "| 接口 | 否决原因 |", "|---|---|"]
    if refuted:
        L += [f"| `{v.endpoint_id}` | {v.reason} |" for v in refuted]
    else:
        L += ["| (无) | |"]

    # 三、存疑
    L += ["", "## 三、存疑待人工确认", "", "| 接口 | 原因 | 复现命令 |", "|---|---|---|"]
    if inconclusive:
        L += [f"| `{v.endpoint_id}` | {v.reason} | `{v.curl}` |" for v in inconclusive]
    else:
        L += ["| (无) | | |"]

    # 附:初筛排除与公开接口
    L += ["", "## 附 1:初筛排除(有防护/无嫌疑)", "", "| 接口 | 原因 |", "|---|---|"]
    L += [f"| `{c['endpoint']}` | {c['reason']} |" for c in sr.cleared] or ["| (无) | |"]
    L += ["", "## 附 2:公开接口(可达)", ""]
    L += [f"- `{p}`" for p in sr.public_ok] or ["- (无)"]
    if sr.unreachable:
        L += ["", "## 附 3:不可达接口", ""]
        L += [f"- `{u['endpoint']}`:{u['error']}" for u in sr.unreachable]
    L += ["", "> 结论仅基于可复现的请求证据;存疑项需人工判断后再定性。", ""]
    return "\n".join(L)


# ══════════ HTML 正式报告(自包含,浏览器直开,可打印为 PDF) ══════════

_HTML_CSS = """
body{font-family:"Microsoft YaHei",system-ui,sans-serif;color:#24303a;max-width:960px;
 margin:24px auto;padding:0 24px;font-size:14px;line-height:1.6;background:#fff}
h1{font-size:22px;color:#123f4a;border-bottom:3px solid #1B6B7A;padding-bottom:8px}
h2{font-size:16px;color:#1B6B7A;margin-top:28px;border-left:4px solid #1B6B7A;padding-left:8px}
h3{font-size:14px;margin:16px 0 6px;background:#eef4f5;padding:6px 10px;border-radius:6px}
table{border-collapse:collapse;width:100%;margin:8px 0}
th,td{border:1px solid #d8e2e5;padding:6px 10px;text-align:left;font-size:13px;vertical-align:top}
th{background:#eef4f5;color:#50707a;width:110px;font-weight:600}
table.grid th{width:auto}
.bad{color:#b3372f;font-weight:700}.ok{color:#1a7f4b;font-weight:700}
pre{background:#f6fafa;border:1px solid #d8e2e5;border-radius:6px;padding:8px 10px;
 white-space:pre-wrap;word-break:break-all;font-size:12px;font-family:Consolas,monospace}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin:12px 0}
.card{flex:1;min-width:110px;border:1px solid #d8e2e5;border-radius:8px;padding:10px;text-align:center}
.card b{display:block;font-size:24px;margin-bottom:2px}
.meta{color:#607078;font-size:12.5px}
footer{margin-top:32px;border-top:1px solid #d8e2e5;padding-top:8px;color:#8a99a1;font-size:12px}
@media print{body{margin:0}}
"""


def _esc(s: str) -> str:
    import html as _h
    return _h.escape(str(s or ""))


def build_html_report(cfg, endpoints, sr, verdicts, ai_verdicts=None,
                      ai_mode: str = "未配置(Mock 直通)", sensitive_files=None) -> str:
    import time as _t
    by_id = {e.id: e for e in endpoints}
    cand_by_id = {c.endpoint.id: c for c in sr.candidates}
    ai_verdicts = ai_verdicts or {}
    confirmed = [v for v in verdicts if v.status == CONFIRMED]
    refuted = [v for v in verdicts if v.status == REFUTED]
    inconclusive = [v for v in verdicts if v.status == INCONCLUSIVE]

    H = ['<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">',
         '<meta name="viewport" content="width=device-width,initial-scale=1">',
         '<title>未授权接口访问检测报告</title><style>' + _HTML_CSS + '</style></head><body>',
         '<h1>未授权接口访问检测报告</h1>',
         f'<p class="meta">目标 <b>{_esc(cfg.base_url)}</b> · 检测时间 {_t.strftime("%Y-%m-%d %H:%M:%S")} · '
         f'流程:规则初筛 → AI 研判({_esc(ai_mode)}) → 独立复核</p>',
         '<div class="cards">',
         f'<div class="card"><b>{len(endpoints)}</b>检测接口</div>',
         f'<div class="card"><b class="bad">{len(confirmed)}</b>确认漏洞</div>',
         f'<div class="card"><b>{len(refuted)}</b>复核否决</div>',
         f'<div class="card"><b>{len(inconclusive)}</b>存疑待人工</div>',
         f'<div class="card"><b>{len(sr.cleared)}</b>有防护</div>',
         '</div>']

    H.append('<h2>一、确认的未授权访问漏洞</h2>')
    if not confirmed:
        H.append('<p>本次检测未确认未授权访问漏洞。</p>')
    for i, v in enumerate(confirmed, 1):
        c = cand_by_id.get(v.endpoint_id)
        ep = by_id.get(v.endpoint_id)
        ai = ai_verdicts.get(v.endpoint_id)
        H.append(f'<h3>V{i} &nbsp;<code>{_esc(v.endpoint_id)}</code>'
                 f'&nbsp;<span class="bad">{_esc(ep.note[:30]) if ep and ep.note else ""}</span></h3>')
        H.append('<table>')
        H.append(f'<tr><th>预期访问</th><td>需要登录(protected)</td></tr>')
        if c:
            H.append(f'<tr><th>初筛</th><td>{_esc(",".join(c.reasons))}(相似度 {c.similarity:.2f})</td></tr>')
        if ai:
            H.append(f'<tr><th>AI 研判</th><td>{_esc(ai.conclusion)} · 置信 {ai.confidence:.2f}'
                     f'{(" — " + _esc(ai.evidence[:120])) if ai.evidence else ""}</td></tr>')
        H.append(f'<tr><th>独立复核</th><td><span class="ok">{_esc(v.reason)}</span></td></tr>')
        H.append(f'<tr><th>复现命令</th><td><code>{_esc(v.curl)}</code>(任何人均可独立执行)</td></tr>')
        snap = v.fresh_anon
        if snap and snap.body_excerpt:
            H.append(f'<tr><th>匿名响应摘要</th><td>HTTP {snap.status} · {_esc(snap.content_type)}<br>'
                     f'<pre>{_esc(snap.body_excerpt[:400])}</pre></td></tr>')
        H.append('</table>')

    if sensitive_files:
        H.append('<h2>一(附)、敏感文件暴露(匿名可读)</h2>')
        H.append('<table class="grid"><tr><th>文件</th><th>大小</th><th>说明</th></tr>')
        for f in sensitive_files:
            H.append(f'<tr><td><code>{_esc(f["path"])}</code></td><td>{f["size"]}B</td>'
                     f'<td>{_esc(f["reason"])}<br><pre>{_esc(f["excerpt"][:100])}</pre></td></tr>')
        H.append('</table>')

    H.append('<h2>二、复核否决(初筛候选被独立复测排除)</h2>')
    H.append('<table class="grid"><tr><th>接口</th><th>否决原因</th></tr>')
    H += [f'<tr><td><code>{_esc(v.endpoint_id)}</code></td><td>{_esc(v.reason)}</td></tr>'
          for v in refuted] or ['<tr><td colspan="2">(无)</td></tr>']
    H.append('</table>')

    H.append('<h2>三、存疑待人工确认</h2>')
    H.append('<table class="grid"><tr><th>接口</th><th>原因</th><th>复现命令</th></tr>')
    H += [f'<tr><td><code>{_esc(v.endpoint_id)}</code></td><td>{_esc(v.reason)}</td>'
          f'<td><code>{_esc(v.curl)}</code></td></tr>' for v in inconclusive] or \
         ['<tr><td colspan="3">(无)</td></tr>']
    H.append('</table>')

    H.append('<h2>附 1:有防护/无嫌疑接口</h2>')
    H.append('<table class="grid"><tr><th>接口</th><th>原因</th></tr>')
    H += [f'<tr><td><code>{_esc(c["endpoint"])}</code></td><td>{_esc(c["reason"])}</td></tr>'
          for c in sr.cleared] or ['<tr><td colspan="2">(无)</td></tr>']
    H.append('</table>')

    if sr.public_ok:
        H.append('<h2>附 2:公开接口(可达)</h2><p class="meta">' +
                 "、".join(f'<code>{_esc(p)}</code>' for p in sr.public_ok) + '</p>')
    if sr.unreachable:
        H.append('<h2>附 3:不可达接口</h2><ul>' +
                 "".join(f'<li><code>{_esc(u["endpoint"])}</code>:{_esc(u["error"])}</li>'
                         for u in sr.unreachable) + '</ul>')

    H.append(f'<footer>结论仅基于可复现的请求证据;存疑项需人工判断后定性。'
             f'生成于 {_t.strftime("%Y-%m-%d %H:%M:%S")} · unauth_scan</footer>')
    H.append('</body></html>')
    return "\n".join(H)
