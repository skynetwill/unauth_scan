# Changelog

本项目遵循 [Semantic Versioning](https://semver.org/)。

## [1.0.0] - 2026-11-12

首个公开发布版本(工程化)。

### 新增
- SARIF 2.1.0 输出(`report.sarif`):可直接导入 GitHub Code Scanning 与各类 CI 平台;
  Web 服务新增 `GET /api/scans/{id}/sarif` 下载接口(规则 UA001=未授权接口访问/CWE-306,
  UA002=敏感文件匿名可读/CWE-538;confirmed→error,inconclusive→warning,refuted 不上报)
- GitHub Actions CI:Python 3.10/3.11/3.12 测试矩阵 + ruff lint + Docker 镜像构建
- `pyproject.toml`(CLI 入口 `unauth-scan`)、`SECURITY.md`、英文 README
- AGPL-3.0 开源协议

### 核心能力(自初始版本)
- 三段流水线:规则初筛 → AI 研判(可选,未配置时 Mock 直通)→ 独立复核
- 双请求差异初筛(带凭证 vs 完全去凭证)+ 泄露标记实锤判定
- 写操作双发验证、ID 解析复测(IdResolver)
- 接口自动发现(OpenAPI 文档探测 + 同源爬虫)、敏感文件探测(.git/.env/备份)
- FastAPI 服务化 + Docker 一键部署;白名单/限速/脱敏/停止开关
- 内置演示靶场 + 标准答案,支持"仅规则/规则+AI/完整三段"效果对比
- 77 项测试(单元 + 靶场端到端 + 服务层 + 验收)

## [未发布计划]
- v1.x:PyPI 正式打包、账号 A/B 横向越权(水平权限)检测、流量导入(Burp/mitmproxy)
- v2:多角色 RBAC 矩阵测试、令牌自动续期、GraphQL 支持
