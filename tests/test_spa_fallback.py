"""SPA 首页壳兜底 / 假200报错页 的识别回归测试(2026-12 网段实测发现的误报模式)。"""
from app.config import ScanConfig
from app.models import Endpoint, ProbeResult, ResponseSnapshot
from app.screening import (_looks_like_fake200_notfound, _looks_like_spa_fallback,
                           screen)

SHELL = ("<!DOCTYPE html><html lang=en id=htmlRoot><head>"
         "<script src=/_app.config.js?v=1.0.0></script></head><body><div id=app>"
         "</div></body></html>")


def _snap(status=200, body="", ct="text/html"):
    return ResponseSnapshot(status=status, content_type=ct, body_len=len(body),
                            body_excerpt=body)


def test_spa_fallback_detected():
    anon = _snap(body=SHELL)
    assert _looks_like_spa_fallback(anon, SHELL[:2000]) is True


def test_spa_fallback_not_triggered_without_index():
    anon = _snap(body=SHELL)
    assert _looks_like_spa_fallback(anon, "") is False


def test_spa_fallback_not_triggered_for_json():
    anon = _snap(body='{"data": [1,2,3]}', ct="application/json")
    assert _looks_like_spa_fallback(anon, SHELL[:2000]) is False


def test_fake200_notfound():
    assert _looks_like_fake200_notfound(_snap(body="访问地址不存在")) is True
    assert _looks_like_fake200_notfound(_snap(body="404 page not found")) is True
    # 正常业务数据(长)不误伤
    assert _looks_like_fake200_notfound(
        _snap(body='{"list": ["a", "b", "c"], "total": 3}', ct="application/json")) is False


def test_screen_clears_spa_shell_candidates():
    """匿名 200 返回首页壳 → 初筛应清除,不再进候选(原先会因相似度=1 成候选)。"""
    cfg = ScanConfig(base_url="http://t.example")
    ep = Endpoint(id="GET /business/houseRoom/page", method="GET",
                  path="/business/houseRoom/page")
    pr = ProbeResult(endpoint_id=ep.id,
                     authed=_snap(body=SHELL),
                     anon=_snap(body=SHELL))
    sr = screen(cfg, [ep], [pr], index_fp=SHELL[:2000])
    assert sr.candidates == []
    assert any("spa_fallback" in c["reason"] for c in sr.cleared)


def test_screen_keeps_real_json_finding():
    """匿名 200 返回真实业务 JSON → 仍应成为候选(修复不能误伤真发现)。"""
    cfg = ScanConfig(base_url="http://t.example")
    ep = Endpoint(id="GET /api/users", method="GET", path="/api/users")
    data = '{"users": [{"name": "alice", "phone": "13800000000"}]}'
    pr = ProbeResult(endpoint_id=ep.id,
                     authed=_snap(body=data, ct="application/json"),
                     anon=_snap(body=data, ct="application/json"))
    sr = screen(cfg, [ep], [pr], index_fp=SHELL[:2000])
    assert len(sr.candidates) == 1
