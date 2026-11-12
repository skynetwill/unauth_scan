"""模块自测:资源ID复测 + 敏感文件探测。"""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from app.config import ScanConfig
from app.idresolve import IdResolver, harvest_ids
from app.models import Endpoint
from app.pipeline import run_pipeline
from app.sensfiles import SensitiveFileChecker
from localserver import LocalTarget


@pytest.fixture(scope="module")
def target():
    with LocalTarget() as t:
        yield t


def test_harvest_ids():
    from app.models import ProbeResult, ResponseSnapshot
    pr = ProbeResult(endpoint_id="GET /api/orders",
                     authed=ResponseSnapshot(status=200,
                                             body_excerpt='{"orders":[{"id":7}],"total":1}'))
    ids = harvest_ids([pr], [])
    assert "7" in ids


def test_id_retest_confirms(target, tmp_path):
    """占位 404 存疑 → 登录态列表采到真实ID=7 → 匿名读到受保护内容 → 确认。"""
    cfg = ScanConfig(base_url=target.base_url, auth_headers={"Cookie": "session=valid"},
                     min_interval_ms=0)
    eps = [Endpoint(id="GET /api/orders", method="GET", path="/api/orders"),
           Endpoint(id="GET /api/tasks/1", method="GET", path="/api/tasks/1")]

    async def main():
        return await run_pipeline(cfg, eps, tmp_path)
    summary = asyncio.run(main())
    assert "GET /api/tasks/1" in summary["confirmed"]


def test_sensitive_files(target, tmp_path):
    cfg = ScanConfig(base_url=target.base_url, min_interval_ms=0)

    async def main():
        return await run_pipeline(cfg, [Endpoint(id="GET /health", method="GET",
                                                 path="/health", expected_access="public")],
                                  tmp_path)
    summary = asyncio.run(main())
    paths = [f["path"] for f in summary.get("sensitive_files", [])]
    assert any(p.endswith("app.js.map") for p in paths), paths


def test_sensitive_checker_direct(target):
    cfg = ScanConfig(base_url=target.base_url, min_interval_ms=0)

    async def main():
        return await SensitiveFileChecker(cfg).check()
    findings = asyncio.run(main())
    assert any(f["path"].endswith(".map") for f in findings)
    assert not any(f["path"] == "/.git/HEAD" for f in findings)


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))
