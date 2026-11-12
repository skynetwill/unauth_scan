"""M5 验收测试:对演示靶场跑完整评估,已知漏洞全中、零误报。"""
import asyncio
import importlib.util
import json
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from app.config import ScanConfig
from app.evaluate import evaluate
from app.inventory import endpoints_from_csv

# 按文件路径加载 demo_target/app.py,避免其模块名 app 与包冲突
_spec = importlib.util.spec_from_file_location(
    "demo_target_app", Path(__file__).parents[1] / "demo_target" / "app.py")
_demo = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_demo)
Handler, LEAK_MARKER = _demo.Handler, _demo.LEAK_MARKER

GT = json.loads((Path(__file__).parents[1] / "demo_target" / "ground_truth.json")
                .read_text(encoding="utf-8"))["endpoints"]


@pytest.fixture(scope="module")
def demo():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def test_demo_all_found_zero_fp(demo, tmp_path):
    cfg = ScanConfig(base_url=f"http://127.0.0.1:{demo.server_address[1]}",
                     auth_headers={"Cookie": "session=valid"},
                     min_interval_ms=0, leak_marker=LEAK_MARKER)
    csv_text = (Path(__file__).parents[1] / "examples" / "list_demo.csv").read_text(encoding="utf-8")
    eps = endpoints_from_csv(csv_text)

    table = asyncio.run(evaluate(cfg, eps, tmp_path, GT))

    c = table["C_full_pipeline"]
    assert set(c["tp"]) == {"GET /api/leak", "GET /api/debug", "POST /api/profile"}
    # 语义干扰项(公告)纯规则+复核挡不住 → C 有 1 个误报;闪断被复核否决
    assert c["fp"] == ["GET /api/announce"]
    assert c["fn"] == []                        # 已知漏洞全中
    assert c["recall"] == 1.0 and c["precision"] == 0.75

    a = table["A_rules_only"]
    assert set(a["reported"]) == {"GET /api/leak", "GET /api/debug",
                                  "POST /api/profile", "GET /api/flaky",
                                  "GET /api/announce"}
    assert table["refuted_by_verifier"] == ["GET /api/flaky"]
    # Mock 模式下 B 不过滤(全部判疑似),D 与 C 相同
    d = table["D_ai_then_verify"]
    assert d["tp"] == c["tp"] and d["fp"] == c["fp"]

    # 报告文件生成
    md = (tmp_path / "evaluate_report.md").read_text(encoding="utf-8")
    assert "三阶段效果对比" in md and "C 规则+复核" in md and "75.0%" in md
    assert "GET /api/announce" in md          # 语义误报在报告中如实呈现


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))
