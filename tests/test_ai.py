"""模块自测:AI Provider 抽象 / Mock 降级 / 输出解析 / 本地桩服务。"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from app.config import ScanConfig
from app.models import Candidate, Endpoint, ProbeResult, ResponseSnapshot
from app.ai_analyst import analyze, build_evidence, get_provider, provider_label
from app.providers import (MockProvider, OpenAICompatProvider, ProviderError,
                           parse_verdict, SUSPECT, PUBLIC, INSUFFICIENT)


# ---- Mock ----
def test_mock_verdicts():
    p = MockProvider()
    v1 = p.analyze({"endpoint_id": "GET /a", "screening_reasons": ["marker_leak"]})
    assert v1.conclusion == SUSPECT and v1.confidence == 0.95
    v2 = p.analyze({"endpoint_id": "GET /b", "screening_reasons": ["anon_2xx_similar"]})
    assert v2.conclusion == SUSPECT and 0.5 < v2.confidence < 0.9
    v3 = p.analyze({"endpoint_id": "GET /c", "screening_reasons": ["anon_2xx_no_authed_ref"]})
    assert v3.conclusion == INSUFFICIENT


# ---- 输出解析 ----
def test_parse_verdict_fenced():
    text = '好的,研判结果:\n```json\n{"conclusion": "suspect_missing_auth", "evidence": "匿名 200 且同构", ' \
           '"counter_evidence": "", "confidence": 0.8, "next_step": "复核重发"}\n```\n以上。'
    v = parse_verdict(text, "GET /x", "stub")
    assert v.conclusion == SUSPECT and v.confidence == 0.8


def test_parse_verdict_invalid_conclusion_clamped():
    v = parse_verdict('{"conclusion": "definitely_vuln", "confidence": "高"}', "GET /x", "stub")
    assert v.conclusion == INSUFFICIENT and v.confidence == 0.0


def test_parse_verdict_no_json_raises():
    with pytest.raises(ProviderError):
        parse_verdict("模型拒绝回答", "GET /x", "stub")


# ---- 证据包 ----
def test_build_evidence_sanitized_and_capped():
    cand = Candidate(endpoint=Endpoint(id="GET /a", method="GET", path="/a"),
                     reasons=["anon_2xx_similar"], similarity=0.91)
    pr = ProbeResult(
        endpoint_id="GET /a",
        authed=ResponseSnapshot(status=200, body_excerpt="x" * 2000),
        anon=ResponseSnapshot(status=200, body_excerpt="y" * 2000),
    )
    ev = build_evidence(cand, pr)
    assert ev["endpoint_id"] == "GET /a"
    assert len(ev["anon_response"]["body_excerpt"]) == 600
    assert ev["expected_access"] == "protected"


def test_analyze_uses_mock_when_unconfigured():
    cfg = ScanConfig(base_url="http://x")     # 无 AI 配置
    assert isinstance(get_provider(cfg), MockProvider)
    assert "Mock" in provider_label(cfg)
    cands = [Candidate(endpoint=Endpoint(id="GET /a", method="GET", path="/a"),
                       reasons=["marker_leak"], similarity=1.0)]
    out = analyze(cfg, cands)
    assert out["GET /a"].conclusion == SUSPECT and out["GET /a"].provider == "mock"


def test_openai_provider_requires_config():
    with pytest.raises(ProviderError):
        OpenAICompatProvider("", "", "")


# ---- 本地桩:模拟 chat/completions ----
class _StubHandler(BaseHTTPRequestHandler):
    calls = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n))
        _StubHandler.calls.append(body)
        content = json.dumps({
            "conclusion": "public_endpoint", "evidence": "健康检查类接口",
            "counter_evidence": "无认证要求", "confidence": 0.9,
            "next_step": "确认业务上确为公开",
        })
        payload = {"choices": [{"message": {"content": f"```json\n{content}\n```"}}]}
        data = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def test_openai_provider_against_stub():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _StubHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        p = OpenAICompatProvider(base, "sk-test", "stub-model")
        v = p.analyze({"endpoint_id": "GET /health", "screening_reasons": ["anon_2xx_similar"]})
        assert v.conclusion == PUBLIC and v.provider == "openai-compat"
        # 请求侧校验:系统提示包含防注入指令,用户消息包含围栏
        req = _StubHandler.calls[-1]
        sysmsg = req["messages"][0]["content"]
        assert "不可信输入" in sysmsg and req["temperature"] == 0
        assert "```json" in req["messages"][1]["content"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_analyze_error_degrades():
    """Provider 抛错时降级为 insufficient,不阻塞。"""
    class Boom:
        name = "boom"

        def analyze(self, ev):
            raise ProviderError("connection refused")

    import app.ai_analyst as aa
    orig = aa.get_provider
    aa.get_provider = lambda cfg: Boom()
    try:
        cfg = ScanConfig(base_url="http://x")
        cands = [Candidate(endpoint=Endpoint(id="GET /a", method="GET", path="/a"),
                           reasons=["marker_leak"])]
        out = analyze(cfg, cands)
        assert out["GET /a"].conclusion == INSUFFICIENT
        assert "boom" in out["GET /a"].provider
    finally:
        aa.get_provider = orig


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))
