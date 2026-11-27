"""模块自测:inventory(OpenAPI / CSV 导入)。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.inventory import endpoints_from_openapi, endpoints_from_csv, load_inventory
from app.models import PUBLIC, PROTECTED


SPEC = {
    "openapi": "3.0.0",
    "servers": [{"url": "https://demo.local/api/v1"}],
    "paths": {
        "/health": {"get": {"summary": "健康检查", "security": []}},
        "/users/{id}": {
            "parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}],
            "get": {"summary": "查用户", "security": [{"bearerAuth": []}]},
        },
        "/users": {
            "get": {"summary": "列表", "parameters": [{"name": "page", "in": "query", "example": 2}],
                     "security": [{"bearerAuth": []}]},
            "post": {"summary": "创建", "requestBody": {"content": {"application/json": {"example": {"name": "t"}}}},
                      "security": [{"bearerAuth": []}]},
        },
    },
}


def test_openapi_basic():
    eps = endpoints_from_openapi(SPEC, public_paths=["/api/v1/health"])
    by_id = {e.id: e for e in eps}
    # server 前缀拼接
    assert "GET /api/v1/health" in by_id
    assert "GET /api/v1/users/1" in by_id        # 路径参数无 example → '1'
    assert "GET /api/v1/users?page=2" in by_id   # 查询参数取 example
    assert "POST /api/v1/users" in by_id
    assert len(eps) == 4


def test_openapi_access_strict():
    # security:[] 但不在 public_paths 白名单 → 仍 protected(从严)
    eps = endpoints_from_openapi(SPEC, public_paths=["/api/v1/health"])
    by_id = {e.id: e for e in eps}
    assert by_id["GET /api/v1/health"].expected_access == PUBLIC
    assert by_id["GET /api/v1/users?page=2"].expected_access == PROTECTED
    # 不给 public_paths:/health 属基础设施白名单,security:[] 时仍自动 public;
    # 其余业务接口保持 protected(从严)
    eps2 = endpoints_from_openapi(SPEC)
    by2 = {e.id: e for e in eps2}
    assert by2["GET /api/v1/health"].expected_access == PUBLIC
    assert by2["GET /api/v1/users?page=2"].expected_access == PROTECTED
    assert by2["POST /api/v1/users"].expected_access == PROTECTED


def test_openapi_body():
    eps = endpoints_from_openapi(SPEC)
    post = [e for e in eps if e.method == "POST"][0]
    assert post.body == '{"name": "t"}'


def test_csv():
    text = """# 注释行
method,path,access,note
GET,/health,public,健康检查
GET,/orders,,订单列表(默认protected)
POST,/admin/export,protected,导出
"""
    eps = endpoints_from_csv(text)
    assert len(eps) == 3
    assert eps[0].expected_access == PUBLIC
    assert eps[1].expected_access == PROTECTED
    assert eps[2].method == "POST" and eps[2].path == "/admin/export"


def test_load_inventory_dispatch(tmp_path):
    import json, yaml
    spec_file = tmp_path / "spec.yaml"
    spec_file.write_text(yaml.safe_dump(SPEC), encoding="utf-8")
    eps = load_inventory(spec_file, public_paths=["/api/v1/health"])
    assert len(eps) == 4

    csv_file = tmp_path / "list.csv"
    csv_file.write_text("GET,/a,public\nGET,/b\n", encoding="utf-8")
    eps2 = load_inventory(csv_file)
    assert len(eps2) == 2

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"foo": 1}), encoding="utf-8")
    try:
        load_inventory(bad)
        assert False, "非 OpenAPI 文件应报错"
    except ValueError:
        pass


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))
