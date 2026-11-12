"""SARIF 2.1.0 输出模块自测:结构合法性、confirmed/inconclusive/敏感文件映射。"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import ScanConfig
from app.models import Endpoint
from app.sarif import build_sarif, dumps_sarif
from app.screening import ScreeningResult
from app.verifier import Verdict, CONFIRMED, REFUTED, INCONCLUSIVE


def _cfg():
    return ScanConfig(base_url="http://127.0.0.1:18080")


def _verdict(eid, status, reason="test", curl="curl -i 'http://127.0.0.1:18080/api/x'"):
    return Verdict(endpoint_id=eid, status=status, reason=reason, curl=curl)


def test_sarif_basic_structure():
    eps = [Endpoint(id="ep1", method="GET", path="/api/orders")]
    sr = ScreeningResult()
    v = _verdict("ep1", CONFIRMED, reason="匿名响应含泄露标记")
    s = build_sarif(_cfg(), eps, sr, [v], sensitive_files=[
        {"path": "/.env", "size": 120, "reason": "环境配置", "excerpt": "DB_PASS=..."}
    ])
    assert s["version"] == "2.1.0"
    assert s["$schema"].endswith("sarif-schema-2.1.0.json")
    run = s["runs"][0]
    assert run["tool"]["driver"]["name"] == "unauth_scan"
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert {"UA001", "UA002"} <= rule_ids
    # 1 个接口结果 + 1 个敏感文件
    assert len(run["results"]) == 2
    by_rule = {r["ruleId"]: r for r in run["results"]}
    assert by_rule["UA001"]["level"] == "error"
    assert by_rule["UA002"]["level"] == "error"
    assert "curl" in by_rule["UA001"]["message"]["text"]


def test_sarif_status_mapping():
    eps = [Endpoint(id=f"ep{i}", method="GET", path=f"/api/e{i}") for i in range(3)]
    sr = ScreeningResult()
    verdicts = [
        _verdict("ep0", CONFIRMED),
        _verdict("ep1", INCONCLUSIVE, reason="响应相似但无标记"),
        _verdict("ep2", REFUTED, reason="401"),
    ]
    s = build_sarif(_cfg(), eps, sr, verdicts)
    levels = [r["level"] for r in s["runs"][0]["results"]]
    # refuted 不进 SARIF;inconclusive → warning;confirmed → error
    assert levels.count("error") == 1
    assert levels.count("warning") == 1
    assert len(levels) == 2


def test_sarif_fingerprint_stable():
    """同一接口跨次扫描指纹不变(CI 去重依赖)。"""
    eps = [Endpoint(id="ep1", method="GET", path="/api/orders")]
    s1 = build_sarif(_cfg(), eps, ScreeningResult(), [_verdict("ep1", CONFIRMED)])
    s2 = build_sarif(_cfg(), eps, ScreeningResult(), [_verdict("ep1", CONFIRMED)])
    fp1 = s1["runs"][0]["results"][0]["fingerprints"]["endpoint/v1"]
    fp2 = s2["runs"][0]["results"][0]["fingerprints"]["endpoint/v1"]
    assert fp1 == fp2 and len(fp1) == 16


def test_sarif_json_serializable_and_utf8():
    eps = [Endpoint(id="ep1", method="GET", path="/api/orders")]
    v = _verdict("ep1", CONFIRMED, reason="匿名响应含泄露标记 UNAUTH-MARK-x")
    text = dumps_sarif(build_sarif(_cfg(), eps, ScreeningResult(), [v]))
    obj = json.loads(text)
    assert obj["runs"][0]["results"][0]["message"]["text"].startswith("未授权访问确认")
