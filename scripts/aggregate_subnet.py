"""汇总网段扫描结果:聚合 <runs>/subnet_x.x.x.x-y/services/*/scan_result.json → 总报告。

用法:python scripts/aggregate_subnet.py runs/subnet_10.0.0.0-24
(目录名由 subnet_sweep.py 按目标网段生成)
"""
import json
import sys
import time
from pathlib import Path

OUT_DIR = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("runs/subnet_scan")
if not OUT_DIR.is_dir():
    sys.exit(f"目录不存在:{OUT_DIR}")

recon = json.loads((OUT_DIR / "recon.json").read_text(encoding="utf-8"))
title_by_url = {s["url"]: s.get("title", "") for h in recon["hosts"] for s in h["services"]}

rows = []
for d in sorted((OUT_DIR / "services").iterdir()):
    f = d / "scan_result.json"
    if not f.is_file():
        rows.append({"dir": d.name, "base_url": "", "status": "未完成"})
        continue
    r = json.loads(f.read_text(encoding="utf-8"))
    meta = r.get("meta", {})
    url = meta.get("base_url", "")
    confirmed = [v for v in r.get("verdicts", []) if v["status"] == "confirmed"]
    rows.append({
        "dir": d.name,
        "base_url": url,
        "title": title_by_url.get(url, ""),
        "endpoints": meta.get("endpoints", 0),
        "confirmed": [v["endpoint_id"] for v in confirmed],
        "confirmed_detail": [
            {"id": v["endpoint_id"], "reason": v["reason"], "sim": v.get("similarity")}
            for v in confirmed],
        "refuted": sum(1 for v in r.get("verdicts", []) if v["status"] == "refuted"),
        "inconclusive": sum(1 for v in r.get("verdicts", []) if v["status"] == "inconclusive"),
        "sensitive_files": r.get("sensitive_files", []),
        "chain_findings": r.get("chain_findings", []),
        "elapsed_s": meta.get("elapsed_s", 0),
        "ai_mode": meta.get("ai_mode", ""),
    })

(OUT_DIR / "subnet_summary.json").write_text(
    json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")

# ── Markdown 总报告 ──
done = [r for r in rows if r.get("base_url")]
L = []
L.append(f"# {recon.get('network', OUT_DIR.name)} 网段未授权访问扫描总报告")
L.append("")
L.append(f"- 扫描时间:{time.strftime('%Y-%m-%d %H:%M')}(聚合)")
L.append(f"- 模式:无凭证盲扫(发现层自动剔除写操作,仅 GET;全局限速)")
L.append(f"- 服务数:{len(done)} 个已产出结果 / {len(rows) - len(done)} 个未完成或超时")
L.append("")
L.append("## 一、总览")
L.append("")
L.append("| # | 服务 | 标题 | 接口 | 确认 | 否决 | 存疑 | 敏感文件 | 耗时 |")
L.append("|---|------|------|------|------|------|------|----------|------|")
for i, r in enumerate(done, 1):
    t = (r["title"] or "-")[:20]
    L.append(f"| {i} | `{r['base_url']}` | {t} | {r['endpoints']} | "
             f"**{len(r['confirmed'])}** | {r['refuted']} | {r['inconclusive']} | "
             f"{len(r['sensitive_files'])} | {r['elapsed_s']}s |")
L.append("")
tot_conf = sum(len(r["confirmed"]) for r in done)
tot_sf = sum(len(r["sensitive_files"]) for r in done)
L.append(f"**合计:确认 {tot_conf} 项匿名可读接口、{tot_sf} 个敏感文件。**")
L.append("")

L.append("## 二、确认项明细(匿名可直接读取)")
L.append("")
for r in done:
    if not r["confirmed"]:
        continue
    L.append(f"### {r['base_url']} {('— ' + r['title']) if r['title'] else ''}")
    L.append("")
    for item in r["confirmed_detail"]:
        sim = f", sim={item['sim']}" if item.get("sim") else ""
        L.append(f"- `{item['id']}` {item['reason'][:60]}{sim}")
    L.append("")

sf_any = [r for r in done if r["sensitive_files"]]
if sf_any:
    L.append("## 三、敏感文件")
    L.append("")
    for r in sf_any:
        L.append(f"### {r['base_url']}")
        for sf in r["sensitive_files"]:
            L.append(f"- `{sf.get('path', sf.get('url', '?'))}` — {sf.get('reason', sf.get('type', ''))}"[:120])
        L.append("")

ch_any = [r for r in done if r.get("chain_findings")]
if ch_any:
    L.append("## 四、攻击链发现")
    L.append("")
    for r in ch_any:
        for c in r["chain_findings"]:
            L.append(f"- {r['base_url']}:{c.get('description', '')}")
    L.append("")

L.append("## 五、方法说明与结论边界")
L.append("")
L.append("- 本扫描为**无凭证盲扫**:所有\"确认\"均指该接口无需任何身份凭证即可读取到非兜底页内容。")
L.append("- 已过滤三类假阳性:SPA 首页壳兜底、假200报错文案、短 HTML 报错页。")
L.append("- 确认项中的公开性质接口(如通知、配置)需人工判定业务属性后定级。")
L.append("- 存疑项多为 404(需真实资源 ID)或需特定参数,已留档待深测。")
L.append("")

(OUT_DIR / "网段扫描总报告.md").write_text("\n".join(L), encoding="utf-8")
print(f"聚合完成:{len(done)} 个服务 | 确认 {tot_conf} | 敏感文件 {tot_sf}")
print(f"→ {OUT_DIR / 'subnet_summary.json'}")
print(f"→ {OUT_DIR / '网段扫描总报告.md'}")
