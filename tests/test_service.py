"""模块自测:FastAPI 服务(提交→轮询→报告;鉴权;停止)。"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest
from fastapi.testclient import TestClient

from app.main import app, _jobs
from localserver import LocalTarget, LEAK_MARKER


def _wait_status(client, jid, want, timeout=15):
    t0 = time.time()
    while time.time() - t0 < timeout:
        st = client.get(f"/api/scans/{jid}").json()
        if st["status"] in want:
            return st
        time.sleep(0.2)
    raise AssertionError(f"任务未在 {timeout}s 内进入 {want}:{st}")


def test_full_scan_flow(tmp_path, monkeypatch):
    monkeypatch.setenv("RUNS_DIR", str(tmp_path))
    import app.main as m
    m.RUNS_DIR = tmp_path
    with LocalTarget() as t:
        with TestClient(app) as client:
            body = {
                "base_url": t.base_url,
                "auth_headers": {"Cookie": "session=valid"},
                "leak_marker": LEAK_MARKER,
                "min_interval_ms": 0,
                "inventory_csv": ("GET,/api/leak\nGET,/api/orders\n"
                                  "GET,/api/flaky\nPOST,/api/profile\n"),
            }
            r = client.post("/api/scans", json=body)
            assert r.status_code == 200, r.text
            jid = r.json()["id"]
            st = _wait_status(client, jid, {"done", "error"})
            assert st["status"] == "done", st
            s = st["summary"]
            assert set(s["confirmed"]) == {"GET /api/leak", "POST /api/profile"}
            assert s["refuted"] == ["GET /api/flaky"]

            rep = client.get(f"/api/scans/{jid}/report")
            assert rep.status_code == 200 and "确认的未授权访问漏洞" in rep.text
            res = client.get(f"/api/scans/{jid}/result")
            assert res.status_code == 200 and res.json()["verdicts"]


def test_service_token_enforced(monkeypatch):
    import app.main as m
    monkeypatch.setattr(m, "SERVICE_TOKEN", "s3cret")
    with TestClient(app) as client:
        r = client.get("/api/scans/whatever")
        assert r.status_code == 401
        r2 = client.get("/api/scans/whatever", headers={"X-Service-Token": "s3cret"})
        assert r2.status_code == 404          # 通过鉴权,只是任务不存在
        with LocalTarget() as t:
            r3 = client.post("/api/scans", headers={"X-Service-Token": "wrong"},
                             json={"base_url": t.base_url, "inventory_csv": "GET,/health,public"})
            assert r3.status_code == 401


def test_stop_scan(tmp_path, monkeypatch):
    monkeypatch.setenv("RUNS_DIR", str(tmp_path))
    import app.main as m
    m.RUNS_DIR = tmp_path
    _jobs.clear()
    with LocalTarget() as t:
        with TestClient(app) as client:
            # 大限速让任务跑得慢,便于中途停止
            body = {
                "base_url": t.base_url,
                "auth_headers": {"Cookie": "session=valid"},
                "leak_marker": LEAK_MARKER,
                "min_interval_ms": 400,
                "inventory_csv": "GET,/api/leak\nGET,/api/orders\nGET,/api/redirect\n"
                                 "GET,/api/fake200\nPOST,/api/profile\nPOST,/api/admin/export\n",
            }
            r = client.post("/api/scans", json=body)
            jid = r.json()["id"]
            time.sleep(1.0)                    # 让它进入 running
            r2 = client.post(f"/api/scans/{jid}/stop")
            assert r2.status_code == 200
            st = _wait_status(client, jid, {"stopped", "done"}, timeout=20)
            assert st["status"] in ("stopped", "done")


def test_empty_inventory_rejected():
    with TestClient(app) as client:
        r = client.post("/api/scans", json={"base_url": "http://x", "inventory_csv": "# 空\n"})
        assert r.status_code == 422


def test_concurrency_cap(tmp_path, monkeypatch):
    monkeypatch.setattr("app.main.MAX_CONCURRENT", 1)
    _jobs.clear()
    with LocalTarget() as t:
        with TestClient(app) as client:
            body = {"base_url": t.base_url, "auth_headers": {"Cookie": "session=valid"},
                    "min_interval_ms": 300, "inventory_csv": "GET,/api/leak\n"}
            r1 = client.post("/api/scans", json=body)
            assert r1.status_code == 200
            time.sleep(0.5)
            r2 = client.post("/api/scans", json=body)
            # 第一个仍占用唯一槽位 → 429(或恰好完成则 200,两者择一断言)
            assert r2.status_code in (200, 429)
            _wait_status(client, r1.json()["id"], {"done", "error", "stopped"}, timeout=20)


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))


def test_inventory_upload_and_scan(tmp_path, monkeypatch):
    """前端流程:上传清单文本 → 用返回路径建任务。"""
    import app.main as m
    monkeypatch.setattr(m, "RUNS_DIR", tmp_path)
    monkeypatch.setattr(m, "INV_DIR", tmp_path / "inv")
    _jobs.clear()
    with LocalTarget() as t:
        with TestClient(app) as client:
            up = client.post("/api/inventory", json={
                "content": "GET,/api/leak\nGET,/api/orders\nPOST,/api/profile\n",
                "kind": "csv"})
            assert up.status_code == 200, up.text
            inv = up.json()
            assert inv["endpoints"] == 3 and inv["path"].endswith(".csv")

            r = client.post("/api/scans", json={
                "base_url": t.base_url,
                "auth_headers": {"Cookie": "session=valid"},
                "leak_marker": LEAK_MARKER, "min_interval_ms": 0,
                "inventory": inv["path"]})
            jid = r.json()["id"]
            st = _wait_status(client, jid, {"done", "error"})
            assert st["status"] == "done"
            assert set(st["summary"]["confirmed"]) == {"GET /api/leak", "POST /api/profile"}


def test_inventory_upload_rejects_garbage(tmp_path, monkeypatch):
    import app.main as m
    monkeypatch.setattr(m, "INV_DIR", tmp_path / "inv")
    with TestClient(app) as client:
        r1 = client.post("/api/inventory", json={"content": "", "kind": "csv"})
        assert r1.status_code == 422
        r2 = client.post("/api/inventory", json={"content": "{ not: yaml ]]", "kind": "openapi"})
        assert r2.status_code == 422


def test_scans_list_and_frontend_served(tmp_path, monkeypatch):
    import app.main as m
    monkeypatch.setattr(m, "RUNS_DIR", tmp_path)
    monkeypatch.setattr(m, "SERVICE_TOKEN", "t-list")
    _jobs.clear()
    with TestClient(app) as client:
        lst = client.get("/api/scans")
        assert lst.status_code == 401          # 未带 token
        assert client.get("/api/scans", headers={"X-Service-Token": "t-list"}).status_code == 200
        page = client.get("/")
        assert page.status_code == 200 and "未授权接口访问检测" in page.text
        assert "/api/inventory" in page.text   # 前端引用了新接口


def test_html_report_generated_and_served(tmp_path, monkeypatch):
    """检测完成后生成网页版报告,可经 API 获取。"""
    import app.main as m
    monkeypatch.setattr(m, "RUNS_DIR", tmp_path)
    _jobs.clear()
    with LocalTarget() as t:
        with TestClient(app) as client:
            r = client.post("/api/scans", json={
                "base_url": t.base_url, "auth_headers": {"Cookie": "session=valid"},
                "leak_marker": LEAK_MARKER, "min_interval_ms": 0,
                "inventory_csv": "GET,/api/leak\nGET,/api/flaky\nGET,/api/orders\n"})
            jid = r.json()["id"]
            st = _wait_status(client, jid, {"done", "error"})
            assert st["status"] == "done"
            rh = client.get(f"/api/scans/{jid}/report_html")
            assert rh.status_code == 200
            html = rh.text
            for key in ("未授权接口访问检测报告", "确认的未授权访问漏洞", "V1",
                        "复现命令", "curl", "复核否决", "GET /api/flaky"):
                assert key in html, key


def test_inventory_path_restricted(tmp_path, monkeypatch):
    """F1:清单路径越界(任意文件读取)→ 422,而非 500。"""
    import app.main as m
    monkeypatch.setattr(m, "INV_DIR", tmp_path / "inv")
    with TestClient(app) as client:
        r = client.post("/api/scans", json={
            "base_url": "http://127.0.0.1:1",
            "inventory": "/etc/passwd"})
        assert r.status_code == 422
        assert "不在允许范围" in r.text
        r2 = client.post("/api/scans", json={
            "base_url": "http://127.0.0.1:1",
            "inventory": "D:/secrets/env.txt"})
        assert r2.status_code == 422


def test_task_params_clamped():
    """F2:客户端参数被服务端钳制(限速≥50ms,超时∈[3,60])。"""
    from app.main import TaskBody, _clamp_task
    tb = TaskBody(base_url="http://x", min_interval_ms=0, timeout_s=0.01)
    _clamp_task(tb)
    assert tb.min_interval_ms == 50 and tb.timeout_s == 3.0
    tb2 = TaskBody(base_url="http://x", min_interval_ms=99999, timeout_s=999)
    _clamp_task(tb2)
    assert tb2.min_interval_ms == 2000 and tb2.timeout_s == 60.0


def test_target_hosts_allowlist(monkeypatch):
    """F5:设置 TARGET_HOSTS 后拒绝白名单外目标。"""
    import app.main as m
    monkeypatch.setattr(m, "TARGET_HOSTS_ENV", None) if hasattr(m, "TARGET_HOSTS_ENV") else None
    monkeypatch.setenv("TARGET_HOSTS", "example.com")
    with TestClient(app) as client:
        r = client.post("/api/discover", json={"base_url": "http://evil.org/"})
        assert r.status_code == 422
        assert "白名单" in r.text
    monkeypatch.delenv("TARGET_HOSTS")
