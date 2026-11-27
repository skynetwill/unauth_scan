"""FastAPI 服务:提交扫描任务、查状态、取报告、停止。部署见 deploy/。

启动:python -m app.main   (默认 0.0.0.0:8080,端口可用 PORT 环境变量覆盖)
鉴权:设置环境变量 SERVICE_TOKEN 后,所有 /api/* 需带 X-Service-Token 头。
"""
from __future__ import annotations

import asyncio
import os
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Optional

from fastapi import Depends, FastAPI, HTTPException, Security
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.security import APIKeyHeader
from pydantic import BaseModel

from .config import ScanConfig
from .inventory import load_inventory
from .pipeline import run_pipeline
from .safety import StopSwitch

app = FastAPI(title="unauth_scan", version="0.1.0",
              description="未授权接口访问黑盒检测:规则初筛 → AI 研判 → 独立复核",
              redoc_url=None, docs_url=None)
from fastapi.staticfiles import StaticFiles
from pathlib import Path as _P

_static_dir = _P(__file__).parent / "static"
if _static_dir.is_dir():
    app.mount("/static", StaticFiles(directory=str(_static_dir)), name="static")

# 自定义文档页:资源本地化(默认 CDN 在国内时通时断),并记住填过的 Token
_DOCS_HTML = """<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>unauth_scan - Swagger UI</title>
<link rel="stylesheet" href="/static/swagger-ui.css">
</head>
<body>
<div id="swagger-ui"></div>
<script src="/static/swagger-ui-bundle.js"></script>
<script>
window.onload = function () {
  window.ui = SwaggerUIBundle({
    url: "/openapi.json",
    dom_id: "#swagger-ui",
    deepLinking: true,
    persistAuthorization: true
  });
};
</script>
</body>
</html>"""


@app.get("/docs", include_in_schema=False)
async def docs_page():
    return PlainTextResponse(_DOCS_HTML, media_type="text/html")


@app.get("/", include_in_schema=False)
async def index():
    page = _P(__file__).parent / "static" / "index.html"
    if page.is_file():
        return PlainTextResponse(page.read_text(encoding="utf-8"), media_type="text/html")
    return PlainTextResponse(
        "unauth_scan 服务已运行(前端页面缺失)。API 见 /docs。")

RUNS_DIR = Path(os.environ.get("RUNS_DIR", "runs"))
INV_DIR = Path(os.environ.get("INV_DIR", str(RUNS_DIR / "inventories")))
SERVICE_TOKEN = os.environ.get("SERVICE_TOKEN", "")
MAX_CONCURRENT = int(os.environ.get("MAX_CONCURRENT", "2"))
_jobs: Dict[str, "ScanJob"] = {}
_slots = asyncio.Semaphore(MAX_CONCURRENT)


class InventoryBody(BaseModel):
    """清单上传:前端把文件内容读成文本直接提交,服务端落盘返回路径。"""
    content: str
    kind: str = "csv"                      # csv / openapi(yaml 或 json 文本)


class TaskBody(BaseModel):
    """与 CLI 任务文件同构:inventory 改为服务器本地路径或直接内联清单。"""
    base_url: str
    inventory: Optional[str] = None            # 服务器上的清单文件路径
    inventory_csv: Optional[str] = None        # 或直接内联 CSV 文本
    public_paths: list[str] = []
    auth_headers: dict[str, str] = {}
    anon_headers: dict[str, str] = {}
    allowed_hosts: list[str] = []
    leak_marker: Optional[str] = None
    min_interval_ms: int = 200
    timeout_s: float = 15.0
    ai_base_url: str = ""
    ai_api_key: str = ""
    ai_model: str = ""
    no_verify: bool = False


@dataclass
class ScanJob:
    id: str
    status: str = "queued"          # queued / running / done / error / stopped
    created: float = field(default_factory=time.time)
    summary: dict = field(default_factory=dict)
    error: str = ""
    stop: StopSwitch = field(default_factory=StopSwitch)
    task: dict = field(default_factory=dict)
    out_dir: Path = None


_api_key_header = APIKeyHeader(name="X-Service-Token", auto_error=False,
                               description="服务访问令牌(deploy/.env 中的 SERVICE_TOKEN)")


def _check_auth(token: str = Security(_api_key_header)) -> None:
    if SERVICE_TOKEN and token != SERVICE_TOKEN:
        raise HTTPException(401, "X-Service-Token 校验失败")


_auth_deps = [Depends(_check_auth)]


def _check_inventory_path(path: str):
    """清单路径只允许 inventories 目录与项目 examples 目录(防任意文件读取/解析侧信道)。"""
    from pathlib import Path as _P
    allowed_roots = [_P(INV_DIR).resolve(),
                     (_P(__file__).resolve().parent.parent / "examples").resolve()]
    p = _P(path).resolve()
    if not any(str(p).startswith(str(r)) for r in allowed_roots):
        raise HTTPException(422, "inventory 路径不在允许范围(仅 inventories/ 与 examples/);请用 /api/inventory 上传或 inventory_csv 内联")


def _check_target_host(base_url: str):
    """目标治理:设置 TARGET_HOSTS(逗号分隔主机后缀)后,仅允许白名单内的目标。"""
    import os as _os
    from urllib.parse import urlparse as _up
    allow = _os.environ.get("TARGET_HOSTS", "").strip()
    if not allow:
        return
    host = (_up(base_url).hostname or "").lower()
    if not any(host == a.strip() or host.endswith("." + a.strip()) for a in allow.split(",") if a.strip()):
        raise HTTPException(422, f"目标主机不在 TARGET_HOSTS 白名单内")


def _clamp_task(tb: TaskBody):
    """服务端钳制客户端参数:限速下限 50ms,超时 [3,60]s,防滥用。"""
    tb.min_interval_ms = max(50, min(2000, int(tb.min_interval_ms)))
    tb.timeout_s = max(3.0, min(60.0, float(tb.timeout_s)))
    return tb


def _build_job(tb: TaskBody) -> ScanJob:
    _check_target_host(tb.base_url)
    tb = _clamp_task(tb)
    data = tb.model_dump()
    inv_path = data.pop("inventory", None)
    inv_csv = data.pop("inventory_csv", None)
    no_verify = data.pop("no_verify", False)
    data.pop("public_paths", None)
    cfg = ScanConfig(**{k: v for k, v in data.items() if k in ScanConfig.__dataclass_fields__})
    endpoints = []
    try:
        if inv_path:
            _check_inventory_path(inv_path)      # 仅允许清单目录/示例目录,防任意文件读取
            endpoints = load_inventory(inv_path, public_paths=tb.public_paths)
        elif inv_csv:
            from .inventory import endpoints_from_csv
            endpoints = endpoints_from_csv(inv_csv)
    except FileNotFoundError:
        raise HTTPException(422, f"清单文件不存在:{inv_path}")
    if not endpoints:
        raise HTTPException(422, "inventory 或 inventory_csv 至少要能解析出一个接口")
    jid = uuid.uuid4().hex[:12]
    out_dir = RUNS_DIR / jid
    return ScanJob(id=jid, task={"cfg": cfg, "endpoints": endpoints,
                                 "no_verify": no_verify}, out_dir=out_dir)


_JOBS_CAP = 200


async def _execute(job: ScanJob):
    _jobs[job.id] = job
    if len(_jobs) > _JOBS_CAP:                    # 只保留最近 N 个任务,防内存无界增长
        for old_id in sorted(_jobs, key=lambda k: _jobs[k].created)[:-_JOBS_CAP]:
            _jobs.pop(old_id, None)
    job.status = "running"
    async with _slots:
        if job.stop.stopped:
            job.status = "stopped"
            return
        try:
            job.summary = await run_pipeline(
                job.task["cfg"], job.task["endpoints"], job.out_dir,
                stop=job.stop, no_verify=job.task["no_verify"])
            job.status = "stopped" if job.stop.stopped else "done"
        except asyncio.CancelledError:
            job.status = "stopped"
        except Exception as e:                      # 服务不因单任务崩溃
            job.status = "error"
            job.error = f"{type(e).__name__}: {e}"


@app.post("/api/scans", dependencies=_auth_deps)
async def create_scan(tb: TaskBody):
    if len([j for j in _jobs.values() if j.status in ("queued", "running")]) >= MAX_CONCURRENT:
        raise HTTPException(429, f"并发已达上限 {MAX_CONCURRENT},请稍后再试")
    job = _build_job(tb)
    asyncio.create_task(_execute(job))
    return {"id": job.id, "status": job.status,
            "links": {"status": f"/api/scans/{job.id}",
                      "report": f"/api/scans/{job.id}/report",
                      "result": f"/api/scans/{job.id}/result",
                      "stop": f"/api/scans/{job.id}/stop"}}


class DiscoverBody(BaseModel):
    base_url: str
    min_interval_ms: int = 100


@app.post("/api/discover", dependencies=_auth_deps)
async def discover_endpoints(body: DiscoverBody):
    """接口自动发现:OpenAPI 文档探测 + 同站爬虫,返回可编辑的 CSV 清单。"""
    from .discover import discover as _discover
    _check_target_host(body.base_url)
    try:
        res = await _discover(body.base_url, min_interval_ms=max(50, body.min_interval_ms))
    except Exception as e:
        raise HTTPException(422, f"发现失败:{type(e).__name__}: {e}")
    if not res.endpoints:
        raise HTTPException(404, "未发现任何接口(目标无 OpenAPI 文档且首页无可解析内容)")
    csv_text = res.to_csv()
    INV_DIR.mkdir(parents=True, exist_ok=True)
    import uuid as _u
    path = INV_DIR / f"inv_auto_{_u.uuid4().hex[:8]}.csv"
    path.write_text(csv_text, encoding="utf-8")
    return {"endpoints": [{"id": e.id, "method": e.method, "path": e.path,
                           "expected_access": e.expected_access, "note": e.note}
                          for e in res.endpoints],
            "csv": csv_text, "saved_path": str(path),
            "sources": res.sources, "openapi_found": res.openapi_found}


@app.post("/api/inventory", dependencies=_auth_deps)
async def upload_inventory(body: InventoryBody):
    """上传接口清单文本(csv 或 OpenAPI yaml/json),返回服务器路径供任务引用。"""
    content = (body.content or "").strip()
    if not content:
        raise HTTPException(422, "清单内容为空")
    kind = body.kind if body.kind in ("csv", "openapi") else "csv"
    INV_DIR.mkdir(parents=True, exist_ok=True)
    fid = uuid.uuid4().hex[:10]
    path = INV_DIR / f"inv_{fid}.{'csv' if kind == 'csv' else 'yaml'}"
    path.write_text(content, encoding="utf-8")
    try:
        eps = load_inventory(path)
    except Exception as e:
        path.unlink(missing_ok=True)
        raise HTTPException(422, f"清单解析失败:{e}")
    if not eps:
        path.unlink(missing_ok=True)
        raise HTTPException(422, "清单中未解析出任何接口")
    return {"path": str(path), "endpoints": len(eps),
            "preview": [e.id for e in eps[:8]]}


@app.get("/api/scans", dependencies=_auth_deps)
async def scans_list():
    jobs = sorted(_jobs.values(), key=lambda j: -j.created)
    return [{"id": j.id, "status": j.status, "created": j.created,
             "base_url": j.task["cfg"].base_url if j.task else "",
             "endpoints": len(j.task["endpoints"]) if j.task else 0,
             "confirmed": len(j.summary.get("confirmed", [])),
             "error": j.error} for j in jobs[:50]]


@app.get("/api/scans/{jid}", dependencies=_auth_deps)
async def scan_status(jid: str):
    job = _jobs.get(jid)
    if not job:
        raise HTTPException(404, "任务不存在")
    return {"id": job.id, "status": job.status, "error": job.error,
            "summary": job.summary}


@app.post("/api/scans/{jid}/stop", dependencies=_auth_deps)
async def scan_stop(jid: str):
    job = _jobs.get(jid)
    if not job:
        raise HTTPException(404, "任务不存在")
    job.stop.stop()
    return {"id": job.id, "status": "stopping"}


@app.get("/api/scans/{jid}/report", dependencies=_auth_deps)
async def scan_report(jid: str):
    job = _jobs.get(jid)
    if not job:
        raise HTTPException(404, "任务不存在")
    p = job.out_dir / "report.md"
    if not p.exists():
        raise HTTPException(404, "报告尚未生成")
    return FileResponse(p, media_type="text/markdown", filename=f"unauth_scan_{jid}.md")


@app.get("/api/scans/{jid}/report_html", dependencies=_auth_deps)
async def scan_report_html(jid: str):
    job = _jobs.get(jid)
    if not job:
        raise HTTPException(404, "任务不存在")
    p = job.out_dir / "report.html"
    if not p.exists():
        raise HTTPException(404, "报告尚未生成")
    return FileResponse(p, media_type="text/html", filename=f"unauth_scan_{jid}.html")


@app.get("/api/scans/{jid}/result", dependencies=_auth_deps)
async def scan_result(jid: str):
    job = _jobs.get(jid)
    if not job:
        raise HTTPException(404, "任务不存在")
    p = job.out_dir / "scan_result.json"
    if not p.exists():
        raise HTTPException(404, "结果尚未生成")
    return FileResponse(p, media_type="application/json")


@app.get("/api/scans/{jid}/sarif", dependencies=_auth_deps,
         summary="SARIF 2.1.0 结果(可导入 GitHub Code Scanning / CI)")
async def scan_sarif(jid: str):
    job = _jobs.get(jid)
    if not job:
        raise HTTPException(404, "任务不存在")
    p = job.out_dir / "report.sarif"
    if not p.exists():
        raise HTTPException(404, "SARIF 尚未生成")
    return FileResponse(p, media_type="application/json", filename=f"unauth_scan_{jid}.sarif")




def main():
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))


if __name__ == "__main__":
    main()
