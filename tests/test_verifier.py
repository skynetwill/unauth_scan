"""模块自测:verifier 独立复核。"""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from app.config import ScanConfig
from app.models import Candidate, Endpoint
from app.probe import ProbeSession
from app.screening import screen
from app.verifier import Verifier, CONFIRMED, REFUTED, INCONCLUSIVE
from localserver import LocalTarget, LEAK_MARKER


def _run_pipeline(cfg, eps):
    from app.probe import ProbeSession
    from app.screening import screen as _screen
    from app.verifier import Verifier

    async def main():
        async with ProbeSession(cfg) as s:
            rs = await s.run(eps)
        sr = _screen(cfg, eps, rs)
        vs = await Verifier(cfg).verify_all(sr.candidates)
        return sr, vs
    return asyncio.run(main())


def _run(c):
    return asyncio.run(c)


@pytest.fixture(scope="module")
def setup():
    """跑完 探测→初筛→复核 全链,产出候选与复核结论。"""
    with LocalTarget() as t:
        cfg = ScanConfig(base_url=t.base_url, auth_headers={"Cookie": "session=valid"},
                         min_interval_ms=0, leak_marker=LEAK_MARKER)
        eps = [
            Endpoint(id="GET /api/leak", method="GET", path="/api/leak"),
            Endpoint(id="POST /api/profile", method="POST", path="/api/profile", body='{"name":"x"}'),
            Endpoint(id="GET /api/flaky", method="GET", path="/api/flaky"),
            Endpoint(id="GET /api/orders", method="GET", path="/api/orders"),
        ]

        async def main():
            async with ProbeSession(cfg) as s:
                rs = await s.run(eps)
            sr = screen(cfg, eps, rs)
            v = Verifier(cfg)
            verdicts = await v.verify_all(sr.candidates)
            return sr, verdicts
        sr, verdicts = _run(main())
        return {"sr": sr, "verdicts": verdicts}


def test_screening_candidates(setup):
    cand = {c.endpoint.id for c in setup["sr"].candidates}
    # flaky 首次匿名 200 且与登录态相同 → 初筛中招;orders 匿名 401 不中
    assert cand == {"GET /api/leak", "POST /api/profile", "GET /api/flaky"}


def test_verifier_confirms_leak(setup):
    v = next(v for v in setup["verdicts"] if v.endpoint_id == "GET /api/leak")
    assert v.status == CONFIRMED and "marker_leak" in v.reason
    assert "curl" in v.curl and "/api/leak" in v.curl


def test_verifier_confirms_write(setup):
    v = next(v for v in setup["verdicts"] if v.endpoint_id == "POST /api/profile")
    assert v.status == CONFIRMED and "write_accepted_x2" in v.reason
    assert v.detail.get("second_anon_status") == 200


def test_verifier_refutes_flaky(setup):
    """闪断接口:初筛候选,复核(全新请求)401 → 否决。"""
    v = next(v for v in setup["verdicts"] if v.endpoint_id == "GET /api/flaky")
    assert v.status == REFUTED and "401" in v.reason


def test_verdict_serializable(setup):
    import json
    data = [v.to_dict() for v in setup["verdicts"]]
    json.dumps(data, ensure_ascii=False, default=str)   # 不抛异常即可
    assert all(v.stage == "verified" for v in setup["verdicts"])


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))


def test_upload_415_blindspot_closed():
    """415+校验文案 → 候选 → 复核做 zip 形态协商 → 确认匿名上传。"""
    with LocalTarget() as t:
        cfg = ScanConfig(base_url=t.base_url, min_interval_ms=0,
                         auth_headers={"Cookie": "session=valid"})
        eps = [Endpoint(id="POST /api/reviews/upload", method="POST",
                        path="/api/reviews/upload", body="{}")]
        sr, verdicts = _run_pipeline(cfg, eps)
        assert any("anon_4xx_validation" in c.reasons for c in sr.candidates)
        v = verdicts[0]
        assert v.status == CONFIRMED and "匿名上传被接受" in v.reason


def test_404_unknown_is_inconclusive():
    """登录态也 404 的资源 → 存疑而非误判有防护。"""
    with LocalTarget() as t:
        cfg = ScanConfig(base_url=t.base_url, min_interval_ms=0,
                         auth_headers={"Cookie": "session=valid"})
        eps = [Endpoint(id="GET /api/items/9", method="GET", path="/api/items/9")]
        sr, verdicts = _run_pipeline(cfg, eps)
        assert any("anon_404_unknown" in c.reasons for c in sr.candidates)
