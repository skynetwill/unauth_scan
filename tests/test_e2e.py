"""端到端测试:CLI 一条命令跑完 清单→探测→初筛→报告。"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.cli import main
from localserver import LocalTarget, LEAK_MARKER


def test_cli_end_to_end(tmp_path):
    with LocalTarget() as t:
        task = {
            "base_url": t.base_url,
            "auth_headers": {"Cookie": "session=valid"},
            "leak_marker": LEAK_MARKER,
            "min_interval_ms": 0,
            "out_dir": str(tmp_path / "run"),
        }
        # 用 CSV 清单(含 flaky 干扰项)
        inv = tmp_path / "list.csv"
        inv.write_text(
            "GET,/health,public\nGET,/api/orders\nGET,/api/leak\nGET,/api/redirect\n"
            "GET,/api/fake200\nGET,/api/flaky\nPOST,/api/profile\nPOST,/api/admin/export\n",
            encoding="utf-8",
        )
        task["inventory"] = str(inv)
        task_file = tmp_path / "task.json"
        task_file.write_text(json.dumps(task), encoding="utf-8")

        rc = main(["scan", "--task", str(task_file)])
        assert rc == 0

        out = tmp_path / "run"
        result = json.loads((out / "scan_result.json").read_text(encoding="utf-8"))
        # 初筛:3 候选(含 flaky 假阳性);复核:2 确认 1 否决
        cand_ids = {c["endpoint"]["id"] for c in result["candidates"]}
        assert cand_ids == {"GET /api/leak", "POST /api/profile", "GET /api/flaky"}
        vd = {v["endpoint_id"]: v for v in result["verdicts"]}
        assert vd["GET /api/leak"]["status"] == "confirmed"
        assert vd["POST /api/profile"]["status"] == "confirmed"
        assert vd["GET /api/flaky"]["status"] == "refuted"
        assert "curl" in vd["GET /api/leak"]["curl"]

        cleared = {c["endpoint"]: c["reason"] for c in result["cleared"]}
        assert cleared["GET /api/orders"] == "anon_401"
        assert cleared["GET /api/fake200"] == "fake200_login_page"
        assert cleared["GET /api/redirect"] == "redirect"
        assert cleared["POST /api/admin/export"] == "anon_403"

        # AI 研判(Mock 直通)已进入流水线与报告
        assert result["meta"]["ai_mode"].startswith("未配置")
        ai = {a["endpoint_id"]: a for a in result["ai_verdicts"]}
        assert ai["GET /api/leak"]["conclusion"] == "suspect_missing_auth"

        md = (out / "report.md").read_text(encoding="utf-8")
        assert "确认的未授权访问漏洞" in md and "V1" in md
        assert "复核否决" in md and "GET /api/flaky" in md
        assert "curl -i" in md
        assert "AI 研判" in md and "mock" in md
        assert result["meta"]["endpoints"] == 8


def test_cli_no_verify_mode(tmp_path):
    """--no-verify:只出初筛结果,报告相应降级。"""
    with LocalTarget() as t:
        inv = tmp_path / "l.csv"
        inv.write_text("GET,/api/leak\n", encoding="utf-8")
        task = {"base_url": t.base_url, "auth_headers": {"Cookie": "session=valid"},
                "leak_marker": LEAK_MARKER, "min_interval_ms": 0,
                "inventory": str(inv), "out_dir": str(tmp_path / "nv")}
        tf = tmp_path / "t.json"
        tf.write_text(json.dumps(task), encoding="utf-8")
        assert main(["scan", "--task", str(tf), "--no-verify"]) == 0
        result = json.loads((tmp_path / "nv" / "scan_result.json").read_text(encoding="utf-8"))
        assert result["meta"]["verified"] is False and result["verdicts"] == []


def test_cli_openapi_inventory(tmp_path):
    import yaml
    with LocalTarget() as t:
        spec = {
            "openapi": "3.0.0",
            "paths": {
                "/api/orders": {"get": {}},
                "/api/leak": {"get": {}},
                "/api/admin/export": {"post": {}},
            },
        }
        inv = tmp_path / "spec.yaml"
        inv.write_text(yaml.safe_dump(spec), encoding="utf-8")
        task = {
            "base_url": t.base_url,
            "auth_headers": {"Cookie": "session=valid"},
            "leak_marker": LEAK_MARKER,
            "min_interval_ms": 0,
            "inventory": str(inv),
            "out_dir": str(tmp_path / "run2"),
        }
        tf = tmp_path / "task2.json"
        tf.write_text(json.dumps(task), encoding="utf-8")
        rc = main(["scan", "--task", str(tf)])
        assert rc == 0
        result = json.loads((tmp_path / "run2" / "scan_result.json").read_text(encoding="utf-8"))
        cand_ids = {c["endpoint"]["id"] for c in result["candidates"]}
        assert cand_ids == {"GET /api/leak"}     # 默认全 protected;/api/orders 匿名 401 被排除


def test_cli_empty_inventory(tmp_path):
    inv = tmp_path / "empty.csv"
    inv.write_text("# 只有一行注释\n", encoding="utf-8")
    task = {"base_url": "http://127.0.0.1:1", "inventory": str(inv), "out_dir": str(tmp_path)}
    tf = tmp_path / "t.json"
    tf.write_text(json.dumps(task), encoding="utf-8")
    assert main(["scan", "--task", str(tf)]) == 2


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))
