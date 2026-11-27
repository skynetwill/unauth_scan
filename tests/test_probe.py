"""模块自测:probe 请求引擎(对本地靶标)。"""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx
import pytest

from app.config import ScanConfig
from app.models import Endpoint, PUBLIC
from app.probe import ProbeSession, ProbeError
from localserver import LocalTarget, LEAK_MARKER


@pytest.fixture(scope="module")
def target():
    with LocalTarget() as t:
        yield t


@pytest.fixture
def cfg(target):
    return ScanConfig(
        base_url=target.base_url,
        auth_headers={"Cookie": "session=valid"},
        min_interval_ms=0,
        leak_marker=LEAK_MARKER,
    )


def _run(coro):
    return asyncio.run(coro)


def test_authed_vs_anon_protected(cfg):
    async def main():
        async with ProbeSession(cfg) as s:
            return await s.probe(Endpoint(id="GET /api/orders", method="GET", path="/api/orders"))
    r = _run(main())
    assert r.authed.status == 200 and r.authed.ok
    assert r.anon.status == 401            # 正确防护:匿名 401
    assert "orders" in r.authed.body_excerpt


def test_leaky_endpoint(cfg):
    async def main():
        async with ProbeSession(cfg) as s:
            return await s.probe(Endpoint(id="GET /api/leak", method="GET", path="/api/leak"))
    r = _run(main())
    assert r.anon.status == 200
    assert LEAK_MARKER in r.anon.body_excerpt


def test_redirect_recorded_not_followed(cfg):
    async def main():
        async with ProbeSession(cfg) as s:
            return await s.probe(Endpoint(id="GET /api/redirect", method="GET", path="/api/redirect"))
    r = _run(main())
    assert r.anon.is_redirect and r.anon.location == "/login"   # 不自动跟随
    assert r.authed.status == 200


def test_fake200_page(cfg):
    async def main():
        async with ProbeSession(cfg) as s:
            return await s.probe(Endpoint(id="GET /api/fake200", method="GET", path="/api/fake200"))
    r = _run(main())
    assert r.anon.status == 200 and "password" in r.anon.body_excerpt


def test_post_with_body(cfg):
    async def main():
        ep = Endpoint(id="POST /api/profile", method="POST", path="/api/profile", body='{"name":"x"}')
        async with ProbeSession(cfg) as s:
            return await s.probe(ep)
    r = _run(main())
    assert r.anon.status == 200 and "updated" in r.anon.body_excerpt
    r2_authed = r.authed
    assert r2_authed.status == 200


def test_endpoint_private_headers_anon_stripped(cfg):
    """接口自带凭证 header 时,匿名请求必须剥离。"""
    async def main():
        ep = Endpoint(id="GET /api/orders", method="GET", path="/api/orders",
                      headers={"X-API-Key": "k-123", "Accept": "application/json"})
        async with ProbeSession(cfg) as s:
            # 借 401 响应验证:剥离 X-API-Key 后(无 Cookie)应为 401
            return await s.probe(ep)
    r = _run(main())
    assert r.authed.status == 200        # 带 Cookie
    assert r.anon.status == 401          # X-API-Key 与 Cookie 均已剥离


def test_whitelist_blocks_foreign_host(cfg):
    bad = ScanConfig(base_url=cfg.base_url)  # 白名单为空 = 仅允许 base_url 主机
    ep = Endpoint(id="GET http://evil.com/x", method="GET", path="http://evil.com/x")

    async def main():
        async with ProbeSession(bad) as s:
            return await s.probe(ep)
    with pytest.raises(ProbeError):
        _run(main())


def test_run_batch_and_rate_limit(cfg):
    cfg.min_interval_ms = 30
    eps = [Endpoint(id=f"GET /health#{i}", method="GET", path="/health", expected_access=PUBLIC)
           for i in range(5)]

    async def main():
        async with ProbeSession(cfg) as s:
            return await s.run(eps)
    results = _run(main())
    assert len(results) == 5 and all(r.authed.status == 200 for r in results)
    import time
    cfg2 = ScanConfig(base_url=cfg.base_url, auth_headers=cfg.auth_headers, min_interval_ms=50)
    t0 = time.monotonic()

    async def main2():
        async with ProbeSession(cfg2) as s:
            await s.run(eps)
    _run(main2())
    assert time.monotonic() - t0 >= 0.4   # 10 个请求 = 9 个间隔 × 50ms


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))


def test_method_negotiation_405(cfg, target):
    """GET 双 405 → 自动切 POST 完成探测。"""
    async def main():
        async with ProbeSession(cfg) as s:
            return await s.probe(Endpoint(id="GET /api/onlypost", method="GET",
                                          path="/api/onlypost"))
    r = _run(main())
    assert r.method_used == "POST"
    assert r.authed.status == 200 and r.anon.status == 401


def test_strip_query_credentials():
    from app.probe import strip_query_credentials
    u = "http://h/api/data?token=abc&page=2&api_key=k1&size=10"
    assert strip_query_credentials(u) == "http://h/api/data?page=2&size=10"
    assert strip_query_credentials("http://h/api/data") == "http://h/api/data"
    assert strip_query_credentials("http://h/a?token=only") == "http://h/a"
