# unauth_scan — 未授权接口访问黑盒检测系统

[![CI](https://github.com/skynetwill/unauth_scan/actions/workflows/ci.yml/badge.svg)](https://github.com/skynetwill/unauth_scan/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

检测"本应登录后才能使用的接口,在完全未登录时仍能读取敏感数据或执行受保护操作"(CWE-306)。
三段流水线:**规则初筛 → AI 研判 → 独立复核**,最终结论只以可复现的请求证据为准。

```text
接口清单 + 访问规则 ──→ ① 双请求差异初筛(带凭证 vs 完全去凭证)
                    ──→ ② AI 研判(未配置 API 时自动 Mock 直通)
                    ──→ ③ 独立复核(全新会话复测,泄露标记/写操作双发)──→ 证据报告
```

## 快速开始(命令行)

```bash
# 1. 启动演示靶场(另开终端;Ctrl+C 退出)
python demo_target/app.py 18080

# 2. 跑一次完整检测
python -m app.cli scan --task examples/task_demo.json
# 输出:runs/demo/report.md(逐条证据链)+ report.html + report.sarif + scan_result.json

# 3. 对靶场标准答案跑三阶段效果对比
python -m app.cli evaluate --task examples/task_demo.json --gt demo_target/ground_truth.json
# 输出:runs/demo/evaluate_report.md(仅规则 / 规则+AI / 完整三段 的 TP/FP/FN 对比)
```

任务文件(`examples/task_demo.json`)字段:`base_url`、`auth_headers`(登录态凭证)、
`leak_marker`(预置测试数据标记,强烈建议配置)、`inventory`(OpenAPI yaml/json 或 CSV 清单)、
`public_paths`(允许匿名的路径,从严生效)、限速与 AI 参数。

## 配置 AI(API 当前留空)

系统在未配置 AI 时自动降级为 **Mock 直通**,链路照常运行。拿到 API 后在任务文件里加三行即可,
代码零改动:

```json
{
  "ai_base_url": "https://your-openai-compatible-endpoint/v1",
  "ai_api_key": "sk-xxx",
  "ai_model": "your-model"
}
```

AI 只做研判(输出 结论/证据/反证/置信度/待验证项),不做终审;证据包带防注入围栏,
接口响应内容视为不可信输入。

## Web 服务部署

```bash
pip install -r requirements.txt
python -m app.main                       # 0.0.0.0:8080,PORT 可改
# 或 Docker 一条命令
cd deploy && docker compose up -d --build
```

接口(交互文档见 /docs):

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | /api/scans | 提交任务(body 同任务文件,inventory 换成 inventory_csv 内联,或服务器路径) |
| GET | /api/scans/{id} | 状态与摘要(confirmed/refuted/存疑) |
| GET | /api/scans/{id}/report | Markdown 报告下载 |
| GET | /api/scans/{id}/report_html | HTML 报告 |
| GET | /api/scans/{id}/sarif | SARIF 2.1.0(可导入 GitHub Code Scanning / CI) |
| GET | /api/scans/{id}/result | 完整 JSON 结果 |
| POST | /api/scans/{id}/stop | 一键停止 |

环境变量:`SERVICE_TOKEN`(服务鉴权,生产必填)、`MAX_CONCURRENT`(并发上限,默认 2)、
`RUNS_DIR`(产物目录)、`PORT`。

## 安全边界(务必遵守)

- 只扫描**已获授权**的目标:白名单(`allowed_hosts`)之外一律拦截,清单混入外部绝对 URL 也会被拦;
- 全局限速(`min_interval_ms`)+ 并发上限 + 停止开关;
- 证据与日志自动脱敏(JWT/Token/Cookie/邮箱/手机号);
- 每个漏洞结论附带匿名形态 `curl` 复现命令,第三人可独立验证。

## 测试

```bash
python -m pytest tests/ -v     # 77 项:单元 + 本地靶标端到端 + 服务层 + 靶场验收 + SARIF
```

## 目录

`app/` 核心模块(config/models/safety/inventory/probe/screening/ai_analyst/providers/
verifier/report/pipeline/evaluate/cli/main) · `demo_target/` 演示靶场+标准答案 ·
`examples/` 示例任务 · `tests/` · `deploy/` Docker。

方案与设计决策见 [方案.md](方案.md)。
