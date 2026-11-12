"""模块自测:接口自动发现(OpenAPI 探测 + 爬虫)。"""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from app.discover import discover, _guess_access
from localserver import LocalTarget


def test_guess_access_conservative():
    assert _guess_access("/health") == "public"
    assert _guess_access("/login") == "public"
    assert _guess_access("/api/orders") == "protected"   # 默认从严
    assert _guess_access("/api/admin/export") == "protected"


def test_discover_openapi_and_crawl():
    with LocalTarget() as t:
        res = asyncio.run(discover(t.base_url, min_interval_ms=0))
    by_id = {e.id: e for e in res.endpoints}
    # OpenAPI 文档命中
    assert res.openapi_found
    for eid in ("GET /health", "GET /api/orders", "GET /api/leak",
                "POST /api/profile", "POST /api/admin/export"):
        assert eid in by_id, eid
    # 爬虫:首页链接 + JS 里的路径
    assert "GET /api/orders" in by_id
    assert "GET /api/debug" in by_id        # 来自 /static/app.js
    # OpenAPI 里 /health security:[] 但未给 public_paths → 判 protected(从严)
    assert by_id["GET /api/orders"].expected_access == "protected"
    assert "openapi:/openapi.json" in res.sources


def test_discover_csv_roundtrip():
    with LocalTarget() as t:
        res = asyncio.run(discover(t.base_url, min_interval_ms=0))
    csv_text = res.to_csv()
    from app.inventory import endpoints_from_csv
    eps = endpoints_from_csv(csv_text)
    assert len(eps) == len(res.endpoints)


def test_discover_service_api(tmp_path, monkeypatch):
    import app.main as m
    monkeypatch.setattr(m, "INV_DIR", tmp_path)
    from fastapi.testclient import TestClient
    with LocalTarget() as t:
        with TestClient(m.app) as client:
            r = client.post("/api/discover", json={"base_url": t.base_url})
            assert r.status_code == 200, r.text
            d = r.json()
            assert d["openapi_found"] and len(d["endpoints"]) >= 5
            assert "GET,/api/orders,protected" in d["csv"]
            assert Path(d["saved_path"]).exists()
            # 空目标 404
            r2 = client.post("/api/discover", json={"base_url": "http://127.0.0.1:1"})
            assert r2.status_code == 404


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))


def test_discover_webpack_chunks_and_write_filter():
    """chunk 映射递归挖掘:多段业务接口入清单,写操作剔除,单段前端路由剔除。"""
    with LocalTarget() as t:
        res = asyncio.run(discover(t.base_url, min_interval_ms=0))
    by_id = {e.id: e for e in res.endpoints}
    assert "GET /shdecs/company/all" in by_id          # 来自 chunk(多段业务路径)
    assert res.sources.get("webpack_chunks", 0) >= 1
    assert "GET /company-add" not in by_id              # 单段前端路由剔除
    assert "GET /shdecs/company/create" not in by_id    # 写操作剔除
    assert res.excluded_writes >= 1
