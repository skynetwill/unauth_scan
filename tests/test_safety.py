"""模块自测:config / models / safety。"""
import asyncio
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import ScanConfig
from app.models import Endpoint, PUBLIC, PROTECTED, ProbeResult, ResponseSnapshot, Candidate, dumps
from app.safety import redact_text, redact_headers, RateLimiter, StopSwitch


# ---- config ----
def test_host_whitelist():
    cfg = ScanConfig(base_url="https://api.example.com", allowed_hosts=["example.com", "other.cn"])
    assert cfg.is_host_allowed("https://api.example.com/v1/users")
    assert cfg.is_host_allowed("https://deep.api.example.com/v1")
    assert cfg.is_host_allowed("https://other.cn/x")
    assert not cfg.is_host_allowed("https://evil.com/")
    assert not cfg.is_host_allowed("https://notexample.com/")   # 后缀伪造
    cfg2 = ScanConfig(base_url="https://only.example.org")
    assert cfg2.is_host_allowed("https://only.example.org/a")
    assert not cfg2.is_host_allowed("https://api.example.org/a")  # 未配置白名单时不放行


# ---- models ----
def test_endpoint_validation():
    e = Endpoint(id="e1", method="get", path="/api/x")
    assert e.method == "GET" and e.expected_access == PROTECTED
    try:
        Endpoint(id="e2", method="GET", path="/x", expected_access="maybe")
        assert False, "应当抛 ValueError"
    except ValueError:
        pass


def test_snapshot_and_dumps():
    snap = ResponseSnapshot(status=200, content_type="application/json", body_len=10, body_excerpt='{"a":1}')
    assert snap.ok and not snap.is_redirect
    pr = ProbeResult(endpoint_id="e1", authed=snap, anon=ResponseSnapshot(status=200, body_len=9, body_excerpt='{"a":1}'))
    c = Candidate(endpoint=Endpoint(id="e1", method="GET", path="/x"), reasons=["anon_2xx_similar"], similarity=0.95)
    s = dumps([pr, c])
    assert '"e1"' in s and "anon_2xx_similar" in s


# ---- safety: 脱敏 ----
def test_redact_text():
    raw = ('token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDE-abcDE-abcDE '
           'Authorization: Bearer abcdefgh12345678 secret=0123456789abcdef0123456789abcdef '
           'contact: tom@example.com 13812345678')
    out = redact_text(raw)
    assert "eyJhbGci" not in out and "<JWT>" in out
    assert "<TOKEN>" in out and "abcdefgh12345678" not in out
    assert "<HEX>" in out
    assert "<EMAIL>" in out and "tom@example.com" not in out
    assert "<PHONE>" in out and "13812345678" not in out


def test_redact_text_length_cap():
    # 用不会被脱敏正则命中的普通长文本验证截断
    assert len(redact_text("响应数据块 " * 2000, max_len=500)) == 500


def test_redact_headers():
    h = redact_headers({"Cookie": "session=abc", "User-Agent": "probe/1.0", "X-API-Key": "k-123"})
    assert h["Cookie"] == "<REDACTED>" and h["X-API-Key"] == "<REDACTED>"
    assert h["User-Agent"] == "probe/1.0"


# ---- safety: 限速 ----
def test_rate_limiter_interval():
    async def run():
        rl = RateLimiter(min_interval_ms=100)
        t0 = time.monotonic()
        for _ in range(3):
            await rl.wait()
        return time.monotonic() - t0
    cost = asyncio.run(run())
    # 3 次请求 = 2 个间隔,每个 100ms
    assert cost >= 0.18, f"3 次请求应至少耗时 ~0.2s,实际 {cost:.3f}s"


def test_rate_limiter_zero():
    async def run():
        rl = RateLimiter(min_interval_ms=0)
        t0 = time.monotonic()
        for _ in range(50):
            await rl.wait()
        return time.monotonic() - t0
    assert asyncio.run(run()) < 0.05


# ---- safety: 停止开关 ----
def test_stop_switch():
    sw = StopSwitch()
    assert not sw.stopped
    sw.stop()
    assert sw.stopped
    try:
        asyncio.run(sw.check())
        assert False
    except asyncio.CancelledError:
        pass


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))
