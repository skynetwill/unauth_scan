"""网段编排层:对授权网段做 存活/端口探测 → HTTP 识别 → 逐服务未授权扫描。

⚠️ 仅对已获书面授权的网段使用(如课程/项目指定的实验网段)。
安全设计:
- 阶段1 只做 TCP 连接探测(不发任何应用层请求);
- 阶段2 每个开放端口只发一个 GET /;
- 阶段3 复用 unauth_scan 流水线:发现层自动剔除写操作接口,只测读;全局限速;
  单服务总预算 3 分钟,防止慢目标拖垮全局。
- 无凭证盲扫模式:发现项均为"候选",结论以报告 + 人工确认为准。

用法:
  python subnet_sweep.py --network 10.0.0.0/24 recon                # 阶段1+2:侦察
  python subnet_sweep.py --network 10.0.0.0/24 scan [--limit N]     # 阶段3:逐服务扫描
  python subnet_sweep.py --network 10.0.0.0/24 scan --only 10.0.0.5:80,10.0.0.9:8080
  python scripts/aggregate_subnet.py runs/subnet_10.0.0.0-24        # 汇总报告
"""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import re
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

NETWORK = None            # 由 main() 按 --network 参数设置(必须是已授权网段)
OUT_DIR = None
RECON_FILE = None
PORTS = [80, 443, 3000, 5000, 8000, 8080, 8081, 8443, 8888, 9000, 9001, 18080]
CONNECT_TIMEOUT = 1.2
CONNECT_CONCURRENCY = 128


def setup(network: str) -> None:
    global NETWORK, OUT_DIR, RECON_FILE
    NETWORK = ipaddress.ip_network(network)
    OUT_DIR = ROOT / "runs" / f"subnet_{str(NETWORK).replace('/', '-')}"
    RECON_FILE = OUT_DIR / "recon.json"

_TITLE = re.compile(r"<title[^>]*>([^<]{0,120})", re.I | re.S)


async def tcp_probe(ip: str, port: int, sem: asyncio.Semaphore) -> bool:
    async with sem:
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), CONNECT_TIMEOUT)
            w.close()
            return True
        except Exception:
            return False


async def http_identify(ip: str, port: int) -> dict | None:
    """对开放端口确认 HTTP 服务并抓取指纹(状态/标题/Server)。"""
    schemes = ["https", "http"] if port in (443, 8443) else ["http", "https"]
    async with httpx.AsyncClient(timeout=4, verify=False, follow_redirects=False) as client:
        for scheme in schemes:
            url = f"{scheme}://{ip}:{port}/"
            try:
                r = await client.get(url)
            except Exception:
                continue
            if r.status_code == 400 and "plain http" in (r.text or "")[:200].lower():
                continue  # 用错协议探到了 HTTPS 端口,换下一种 scheme
            m = _TITLE.search(r.text or "")
            return {
                "port": port, "scheme": scheme, "url": url,
                "status": r.status_code,
                "title": (m.group(1).strip() if m else "")[:100],
                "server": r.headers.get("server", ""),
                "content_type": r.headers.get("content-type", "")[:60],
                "body_len": len(r.content),
            }
    return None


async def recon() -> list[dict]:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    hosts = [str(h) for h in NETWORK.hosts()]
    sem = asyncio.Semaphore(CONNECT_CONCURRENCY)
    t0 = time.monotonic()

    print(f"[1/2] TCP 端口探测:{NETWORK} x {len(PORTS)} 端口 ...")
    tasks = [tcp_probe(ip, p, sem) for ip in hosts for p in PORTS]
    results = await asyncio.gather(*tasks)
    open_map: dict[str, list[int]] = {}
    i = 0
    for ip in hosts:
        opened = []
        for p in PORTS:
            if results[i]:
                opened.append(p)
            i += 1
        if opened:
            open_map[ip] = opened
    print(f"    完成,耗时 {time.monotonic()-t0:.0f}s;存活(有开放端口)主机 {len(open_map)} 台")

    print("[2/2] HTTP 识别(并发)...")
    http_sem = asyncio.Semaphore(48)

    async def identify_one(ip, p):
        async with http_sem:
            return await http_identify(ip, p)

    jobs = [(ip, p) for ip, ports in open_map.items() for p in ports]
    infos = await asyncio.gather(*(identify_one(ip, p) for ip, p in jobs))
    out = []
    for (ip, _), info in zip(jobs, infos):
        if info:
            out.append({"ip": ip, "services": [info]})
            print(f"    {info['url']:42s} HTTP {info['status']:3d}  {info['title'] or info['content_type']}")
    # 同一主机多端口合并
    merged: dict[str, dict] = {}
    for row in out:
        merged.setdefault(row["ip"], {"ip": row["ip"], "services": []})["services"].extend(row["services"])
    out = sorted(merged.values(), key=lambda h: tuple(int(x) for x in h["ip"].split(".")))

    RECON_FILE.write_text(json.dumps({"network": str(NETWORK), "scanned_at": time.strftime("%F %T"),
                                      "hosts": out}, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"侦察结果 → {RECON_FILE}")
    return out


async def scan_service(ip: str, info: dict) -> dict:
    from app.config import ScanConfig
    from app.discover import discover
    from app.pipeline import run_pipeline

    base_url = info["url"]
    out_dir = OUT_DIR / "services" / f"{ip}_{info['port']}"
    cfg = ScanConfig(base_url=base_url, min_interval_ms=100, timeout_s=8, max_concurrency=4)

    async def _run():
        disc = await discover(base_url, min_interval_ms=100, allowed_hosts=[])
        if not disc.endpoints:
            return {"base_url": base_url, "endpoints": 0, "note": "未发现接口"}
        return await run_pipeline(cfg, disc.endpoints, out_dir, no_ai=True)

    # 单服务总预算:发现+扫描+复核全流程超过 3 分钟即放弃(防止慢目标拖垮全局)
    summary = await asyncio.wait_for(_run(), timeout=180)
    summary["service_title"] = info.get("title", "")
    return summary


async def scan(only: str = "", limit: int = 0) -> None:
    if not RECON_FILE.exists():
        sys.exit("先运行:python subnet_sweep.py recon")
    data = json.loads(RECON_FILE.read_text(encoding="utf-8"))
    jobs = []
    for host in data["hosts"]:
        for svc in host["services"]:
            jobs.append((host["ip"], svc))
    if only:
        want = {tuple(x.split(":", 1)) for x in only.split(",")}
        jobs = [(ip, s) for ip, s in jobs if (ip, str(s["port"])) in want]
    if limit:
        jobs = jobs[:limit]

    print(f"共 {len(jobs)} 个 Web 服务待扫描(逐个串行,发现层已剔除写接口)\n")
    summaries = []
    for i, (ip, svc) in enumerate(jobs, 1):
        print(f"[{i}/{len(jobs)}] {svc['url']}  ({svc.get('title') or svc.get('content_type', '')})")
        try:
            s = await scan_service(ip, svc)
        except Exception as e:
            s = {"base_url": svc["url"], "error": f"{type(e).__name__}: {e}"}
        summaries.append(s)
        if s.get("error"):
            print(f"    ✗ {s['error']}")
        else:
            print(f"    接口 {s.get('endpoints', 0)} | 确认 {len(s.get('confirmed', []))} | "
                  f"否决 {len(s.get('refuted', []))} | 存疑 {len(s.get('inconclusive', []))} | "
                  f"敏感文件 {len(s.get('sensitive_files', []))} | {s.get('elapsed_s', 0)}s")

    (OUT_DIR / "subnet_summary.json").write_text(
        json.dumps(summaries, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n汇总 → {OUT_DIR / 'subnet_summary.json'}")


def main():
    if sys.platform == "win32":
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("--network", required=True,
                    help="目标网段(CIDR,如 10.0.0.0/24;必须已获授权)")
    ap.add_argument("mode", choices=["recon", "scan"])
    ap.add_argument("--only", default="", help="仅扫这些 ip:port(逗号分隔)")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()
    setup(args.network)
    if args.mode == "recon":
        asyncio.run(recon())
    else:
        asyncio.run(scan(args.only, args.limit))


if __name__ == "__main__":
    main()
