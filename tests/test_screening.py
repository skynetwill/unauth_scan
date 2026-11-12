"""模块自测:screening 规则初筛(含对本地靶标的判定)。"""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from app.config import ScanConfig
from app.models import Endpoint, ProbeResult, ResponseSnapshot, PUBLIC, PROTECTED
from app.probe import ProbeSession
from app.screening import screen, similarity, json_similarity
from localserver import LocalTarget, LEAK_MARKER


# ---- 相似度函数(纯逻辑) ----
def test_similarity_json_identical():
    a = '{"orders":[{"id":1}],"page":1}'
    assert similarity(a, a) == 1.0


def test_similarity_volatile_ignored():
    a = '{"data":[1,2],"timestamp":"2026-10-27T10:00:00"}'
    b = '{"data":[1,2],"timestamp":"2026-10-27T10:00:05"}'
    assert similarity(a, b) == 1.0          # timestamp 是易变字段


def test_similarity_error_vs_data():
    a = '{"orders":[{"id":1,"owner":"u1"}],"page":1}'
    b = '{"error":"unauthorized","code":401}'
    assert similarity(a, b) < 0.4


def test_similarity_text_html():
    a = "<html><body>Profile Page User A</body></html>"
    b = "<html><body>Profile Page User A</body></html>"
    assert similarity(a, b) == 1.0


def test_json_similarity_nested_partial():
    a = {"user": {"name": "u1", "role": "admin"}, "items": [1, 2]}
    b = {"user": {"name": "u1", "role": "admin"}, "items": [1, 9]}
    s = json_similarity(a, b)
    assert 0.4 < s < 1.0                    # 部分相同


# ---- 对靶标的初筛判定 ----
@pytest.fixture(scope="module")
def screened():
    with LocalTarget() as t:
        cfg = ScanConfig(base_url=t.base_url, auth_headers={"Cookie": "session=valid"},
                         min_interval_ms=0, leak_marker=LEAK_MARKER)
        eps = [
            Endpoint(id="GET /health", method="GET", path="/health", expected_access=PUBLIC),
            Endpoint(id="GET /api/orders", method="GET", path="/api/orders"),
            Endpoint(id="GET /api/leak", method="GET", path="/api/leak"),
            Endpoint(id="GET /api/redirect", method="GET", path="/api/redirect"),
            Endpoint(id="GET /api/fake200", method="GET", path="/api/fake200"),
            Endpoint(id="POST /api/profile", method="POST", path="/api/profile", body='{"name":"x"}'),
            Endpoint(id="POST /api/admin/export", method="POST", path="/api/admin/export", body="{}"),
        ]

        async def main():
            async with ProbeSession(cfg) as s:
                rs = await s.run(eps)
            return screen(cfg, eps, rs)
        return asyncio.run(main())


def test_expected_candidates(screened):
    cand_ids = {c.endpoint.id for c in screened.candidates}
    assert cand_ids == {"GET /api/leak", "POST /api/profile"}
    reasons = {c.endpoint.id: c.reasons for c in screened.candidates}
    assert reasons["GET /api/leak"] == ["marker_leak"]
    assert reasons["POST /api/profile"] == ["anon_2xx_similar"]


def test_expected_cleared(screened):
    cleared = {c["endpoint"]: c["reason"] for c in screened.cleared}
    assert cleared["GET /api/orders"] == "anon_401"
    assert cleared["GET /api/redirect"] == "redirect"
    assert cleared["GET /api/fake200"] == "fake200_login_page"
    assert cleared["POST /api/admin/export"] == "anon_403"


def test_public_recorded(screened):
    assert screened.public_ok == ["GET /health"]
    assert screened.unreachable == []


# ---- 登录态参照缺失时的弱候选 ----
def test_weak_candidate_without_authed_ref():
    cfg = ScanConfig(base_url="http://x", leak_marker=None)
    ep = Endpoint(id="GET /x", method="GET", path="/x")
    pr = ProbeResult(
        endpoint_id="GET /x",
        authed=ResponseSnapshot(status=500, error=""),
        anon=ResponseSnapshot(status=200, body_excerpt='{"data":1}'),
    )
    res = screen(cfg, [ep], [pr])
    assert len(res.candidates) == 1
    assert res.candidates[0].reasons == ["anon_2xx_no_authed_ref"]


def test_unreachable():
    cfg = ScanConfig(base_url="http://x")
    ep = Endpoint(id="GET /y", method="GET", path="/y")
    pr = ProbeResult(endpoint_id="GET /y",
                     anon=ResponseSnapshot(status=0, error="ConnectError"))
    res = screen(cfg, [ep], [pr])
    assert res.unreachable and "ConnectError" in res.unreachable[0]["error"]


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))


def test_app_auth_denied_clears():
    """HTTP 200 但业务层 token 无效 → 视为有防护。"""
    cfg = ScanConfig(base_url="http://x", leak_marker=None)
    ep = Endpoint(id="GET /api/company/all", method="GET", path="/api/company/all")
    pr = ProbeResult(
        endpoint_id="GET /api/company/all",
        authed=ResponseSnapshot(status=200, body_excerpt='{"code":0,"data":[{"name":"工务分公司"}]}'),
        anon=ResponseSnapshot(status=200, body_excerpt='{"code":100002,"message":"token无效"}'),
    )
    res = screen(cfg, [ep], [pr])
    assert res.candidates == []
    assert "app_auth_denied" in res.cleared[0]["reason"]
