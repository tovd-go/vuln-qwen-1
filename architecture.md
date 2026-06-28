# Vuln Platform — 技术架构文档

> 分布式漏洞管理 + 资产探测 + 指纹识别 + 弹性扫描平台
> 版本 1.0 · 2026-05

---

## 1. 产品定位

Vuln Platform 是一套**主从式（Master-Worker）分布式安全平台**。核心思路：

- **Master 端**负责任务编排、工具管理、节点调度、腾讯云弹性伸缩、结果汇聚与前端展示
- **Worker 端**是独立 Agent，连接 Master 拉取任务、调用本地工具执行扫描、回传结构化结果
- **工具层**完全解耦 —— nuclei、fscan、xray、subfinder、httpx 等工具通过「注册表 + 命令模板 + 输出解析器」机制自由扩展，不硬编码

---

## 2. 系统架构

```
┌─────────────────────────────────────────────────────────────┐
│                        Master Server                        │
│                                                             │
│  ┌──────────┐ ┌──────────┐ ┌───────────┐ ┌──────────────┐  │
│  │ REST API │ │Scheduler │ │NodeManager│ │CloudAutoscaler│  │
│  │ (Gin)    │ │(任务分配) │ │(节点管理)  │ │(腾讯云伸缩)   │  │
│  └────┬─────┘ └────┬─────┘ └─────┬─────┘ └──────┬───────┘  │
│       │            │             │               │          │
│  ┌────┴────────────┴─────────────┴───────────────┴───────┐  │
│  │                  Result Processor                      │  │
│  │            (结果解析 → 资产/漏洞入库)                    │  │
│  └────────────────────────┬──────────────────────────────┘  │
│                           │                                  │
│  ┌────────────────────────┴──────────────────────────────┐  │
│  │            PostgreSQL 16 + Redis 7                     │  │
│  └───────────────────────────────────────────────────────┘  │
└─────────────────────────┬───────────────────────────────────┘
                          │ HTTP (Worker API)
          ┌───────────────┼───────────────┐
          │               │               │
   ┌──────┴──────┐ ┌──────┴──────┐ ┌──────┴──────┐
   │  Worker #1  │ │  Worker #2  │ │  Worker #N  │
   │  (CVM/本地) │ │  (CVM/本地) │ │ (腾讯云Spot) │
   │             │ │             │ │              │
   │ ┌─────────┐ │ │ ┌─────────┐ │ │ ┌──────────┐│
   │ │Toolkit  │ │ │ │Toolkit  │ │ │ │ Toolkit  ││
   │ │Executor │ │ │ │Executor │ │ │ │ Executor ││
   │ └────┬────┘ │ │ └────┬────┘ │ │ └─────┬────┘│
   │      │      │ │      │      │ │       │     │
   │ ┌────┴────┐ │ │ ┌────┴────┐ │ │ ┌─────┴───┐ │
   │ │nuclei   │ │ │ │fscan    │ │ │ │xray     │ │
   │ │subfinder│ │ │ │httpx    │ │ │ │naabu    │ │
   │ │httpx    │ │ │ │...      │ │ │ │自定义   │ │
   │ └─────────┘ │ │ └─────────┘ │ │ └─────────┘ │
   └─────────────┘ └─────────────┘ └──────────────┘
```

### 代码分层

```
cmd/
  server/main.go          ← Master 入口
  worker/main.go          ← Worker 独立入口
internal/
  domain/                  ← 领域模型 + 仓储接口
  application/             ← 应用服务（用例）
  interfaces/api/          ← HTTP Handler + 路由
  master/                  ← Master 侧：调度器、节点管理、结果汇聚
  worker/                  ← Worker Agent：注册、拉任务、执行、上报
  toolkit/                 ← 工具执行引擎 + 输出解析器注册表
  cloud/                   ← 腾讯云 CVM 弹性伸缩
  infrastructure/
    persistence/postgres/  ← PG 仓储实现
    persistence/redis/     ← Redis 缓存
    scanner/               ← 本地扫描器适配器（Master 直接执行时的后备）
    export/                ← Excel/CSV 导出
    queue/                 ← NATS JetStream + 内存队列
    config/                ← Viper 配置
    logger/                ← Zap 日志
    otel/                  ← OpenTelemetry
```

---

## 3. 核心领域模型

### 3.1 资产（Asset）

| 字段 | 类型 | 说明 |
|------|------|------|
| id | UUID | 主键 |
| tenant_id | UUID | 租户隔离 |
| asset_type | enum | domain / ip / url / subnet / service |
| value | text | 资产值（域名、IP、URL） |
| host | text | 主机名 |
| ip | INET | IP 地址 |
| port | int | 端口 |
| protocol | text | 协议（http/https） |
| status_code | int | HTTP 状态码 |
| title | text | 网页标题 |
| tech_stack | JSONB | 技术栈 `["nginx","php"]` |
| fingerprints | JSONB | 指纹 `[{name,version,cpe,source}]` |
| cdn | text | CDN 厂商 |
| waf | text | WAF 厂商 |
| tls_info | JSONB | TLS 详情（版本、JA3/JA3S、证书） |
| status | enum | active / inactive / archived |
| source | text | 来源：manual / subfinder / httpx / nuclei |
| parent_id | UUID | 父资产（子域名→主域名） |

### 3.2 漏洞（Vulnerability）

| 字段 | 类型 | 说明 |
|------|------|------|
| severity | enum | critical / high / medium / low / info |
| cvss_score | decimal(3,1) | CVSS 评分 |
| cve_id | text | CVE 编号 |
| template_id | text | Nuclei 模板 ID |
| matched_at | text | 匹配 URL |
| request / response | text | 请求/响应 |
| curl_command | text | 复现命令 |
| proof | text | 漏洞证明 |
| status | enum | open / confirmed / false_positive / accepted / fixed |
| risk_score | int | 风险评分（0-100） |

**风险评分算法**：
```
base = severity映射(critical=100, high=75, medium=50, low=25, info=5)
if cvss_score: score = cvss * 10 (上限100)
if confidence == "low": score *= 0.5
```

### 3.3 扫描任务（ScanTask）

| 字段 | 说明 |
|------|------|
| scan_type | subdomain / port / fingerprint / vuln / full / dns / http / tls / crawl |
| status | pending → queued → running → completed / failed / cancelled |
| priority | 1-10（数字越小优先级越高） |
| targets | 目标列表 `["example.com","test.com"]` |
| config | 扫描配置（超时、速率、模板、标签、端口等） |
| result_summary | 结果摘要（资产数、漏洞数、严重级别分布、耗时） |

**状态机**：
```
pending → queued → running → completed
                  → failed → queued (可重试)
         → cancelled
```

### 3.4 工具注册（Tool）

| 字段 | 说明 |
|------|------|
| name | 工具名（nuclei, fscan, xray ...） |
| category | scanner / enumerator / fingerprint / exploit / custom |
| exec_template | Go 模板命令：`{{.Binary}} -l {{.TargetsFile}} -json -o {{.OutputFile}}` |
| output_type | json / csv / txt / xml |
| output_parser | 解析器名：nuclei / httpx / fscan / xray / naabu / raw |
| default_args | 默认参数 `{"timeout":300,"rate_limit":150}` |
| is_builtin | 是否内置工具 |

### 3.5 工作节点（WorkerNode）

| 字段 | 说明 |
|------|------|
| status | online / offline / busy / provisioning / terminating |
| available_tools | 节点上可用的工具列表 `["nuclei","fscan"]` |
| max_concurrent | 最大并发任务数 |
| running_tasks | 当前运行任务数 |
| instance_id | 腾讯云 CVM InstanceId |
| is_spot | 是否竞价实例 |

---

## 4. 数据库设计

### 4.1 表清单

| 表 | 说明 |
|----|------|
| tenants | 多租户 |
| users | 用户 + RBAC |
| assets | 资产（GIN 索引 + pg_trgm 模糊搜索） |
| asset_relations | 资产关联图谱 |
| scan_tasks | 扫描任务队列 |
| vulnerabilities | 漏洞（去重触发器） |
| nuclei_templates | Nuclei 模板注册表 |
| export_tasks | 异步导出任务 |
| audit_logs | 操作审计（建议按月分区） |
| scheduled_jobs | 定时任务 |
| tools | 工具注册表 |
| worker_nodes | 工作节点 |

### 4.2 关键索引

```sql
-- 资产模糊搜索
CREATE INDEX idx_assets_value_trgm ON assets USING gin(value gin_trgm_ops);
CREATE INDEX idx_assets_tech_stack ON assets USING gin(tech_stack);

-- 任务队列查询
CREATE INDEX idx_scan_tasks_status ON scan_tasks(status);
CREATE INDEX idx_scan_tasks_tenant_type_status ON scan_tasks(tenant_id, scan_type, status);

-- 漏洞去重查询
CREATE INDEX idx_vulns_tenant_severity ON vulnerabilities(tenant_id, severity);
CREATE INDEX idx_vulns_template ON vulnerabilities(template_id);

-- Worker 节点心跳
CREATE INDEX idx_workers_heartbeat ON worker_nodes(last_heartbeat);
```

### 4.3 漏洞自动去重触发器

```sql
-- BEFORE INSERT: 若 (tenant_id, asset_id, template_id, matched_at, status=open) 已存在
-- 则更新 last_seen_at，返回 NULL 阻止插入
CREATE TRIGGER trg_vuln_dedup
  BEFORE INSERT ON vulnerabilities
  FOR EACH ROW EXECUTE FUNCTION dedup_vulnerability();
```

---

## 5. API 接口

### 5.1 认证

| 认证方式 | 适用范围 | 说明 |
|----------|----------|------|
| JWT Bearer Token | 用户 API（`/api/v1/*`） | 携带 tenant_id + user_id |
| X-Worker-Secret | Worker API（`/api/v1/workers/*`） | Worker 密钥 |

### 5.2 用户 API

#### 资产管理

```
GET    /api/v1/assets                      # 列表（支持 type/status/search 分页）
POST   /api/v1/assets                      # 手动创建
GET    /api/v1/assets/:id                  # 详情
PUT    /api/v1/assets/:id                  # 更新
DELETE /api/v1/assets/:id                  # 删除
POST   /api/v1/assets/discover/subdomains  # 子域名发现（subfinder）
POST   /api/v1/assets/fingerprint          # HTTP 指纹（httpx）
GET    /api/v1/assets/stats                # 统计
```

#### 扫描任务

```
GET    /api/v1/scans                       # 任务列表
POST   /api/v1/scans                       # 创建任务
GET    /api/v1/scans/:id                   # 任务详情
POST   /api/v1/scans/:id/cancel            # 取消任务
```

**创建扫描请求示例**：
```json
{
  "name": "全量扫描 example.com",
  "scan_type": "full",
  "targets": ["example.com"],
  "config": {
    "timeout": 600,
    "rate_limit": 200,
    "tags": ["cve", "rce"],
    "severity": ["critical", "high"]
  },
  "priority": 3
}
```

#### 漏洞管理

```
GET    /api/v1/vulnerabilities             # 列表（severity/status/asset_id/search）
GET    /api/v1/vulnerabilities/:id         # 详情
PUT    /api/v1/vulnerabilities/:id/status  # 状态变更
DELETE /api/v1/vulnerabilities/:id         # 删除
GET    /api/v1/vulnerabilities/stats       # 统计
```

#### 工具管理

```
GET    /api/v1/tools                       # 工具列表
POST   /api/v1/tools                       # 注册新工具
DELETE /api/v1/tools/:id                   # 删除工具
```

**注册自定义工具示例**：
```json
{
  "name": "afrog",
  "display_name": "Afrog PoC Scanner",
  "category": "scanner",
  "exec_template": "{{.Binary}} -t {{.TargetsFile}} -o {{.OutputFile}}",
  "output_type": "json",
  "output_parser": "raw",
  "default_args": {"timeout": 300}
}
```

#### 节点管理

```
GET    /api/v1/nodes                       # 在线节点列表
GET    /api/v1/nodes/stats                 # 节点统计
POST   /api/v1/nodes/scale                 # 手动伸缩
```

#### 数据导出

```
POST   /api/v1/exports                     # 创建导出任务
GET    /api/v1/exports                     # 导出任务列表
GET    /api/v1/exports/:id                 # 导出状态
GET    /api/v1/exports/:id/download        # 下载文件
```

### 5.3 Worker API

```
POST   /api/v1/workers/register            # 节点注册
POST   /api/v1/workers/:id/deregister      # 节点注销
POST   /api/v1/workers/:id/heartbeat       # 心跳
POST   /api/v1/workers/tasks/claim         # 拉取任务
POST   /api/v1/workers/tasks/:id/result    # 上报结果
```

---

## 6. 工具执行引擎

### 6.1 执行流程

```
Worker 拉到任务（含 tool_name + exec_template + targets + args）
        │
        ▼
┌───────────────────────────────┐
│  1. 创建工作目录 /tmp/{taskID} │
│  2. 写入 targets.txt           │
│  3. 合并默认参数 + 任务参数     │
│  4. 渲染 Go Template → 命令    │
│  5. sh -c 执行命令             │
│  6. 读取 output 文件 / stdout  │
│  7. 查找 OutputParser          │
│  8. 解析 → []ParsedResult      │
└───────────┬───────────────────┘
            │
            ▼
     统一格式回传 Master
```

### 6.2 模板变量

| 变量 | 说明 |
|------|------|
| `{{.Binary}}` | 工具二进制路径 |
| `{{.TargetsFile}}` | 目标文件路径（每行一个） |
| `{{.OutputFile}}` | 输出文件路径 |
| `{{.WorkDir}}` | 工作目录 |
| `{{.Timeout}}` | 超时（秒） |
| `{{.RateLimit}}` | 速率限制 |
| `{{.Concurrency}}` | 并发数 |
| `{{.TemplatesDir}}` | Nuclei 模板目录 |
| `{{.Domain}}` | 单目标时的域名 |
| `{{.Targets}}` | 单目标时的原始值 |

### 6.3 内置解析器

| 解析器 | 工具 | 输入格式 | 解析逻辑 |
|--------|------|----------|----------|
| `nuclei` | Nuclei | JSONL | 提取 template-id, host, matched-at, severity, request/response, extracted-results |
| `httpx` | HTTPX | JSONL | 提取 host, tech[], cdn, webserver, status_code, TLS, IP |
| `fscan` | FScan | Text | 按 `[+]` 前缀解析 host:port |
| `xray` | Xray | JSONL | 提取 url, plugin |
| `naabu` | Naabu | JSONL | 提取 host, ip, port, protocol |
| `line_per_result` | Subfinder | Text | 每行一个结果 |
| `raw` | 任意 | Raw | 原始输出包装 |

### 6.4 自定义解析器

通过 `ParserRegistry.Register(name, parserFunc)` 注册：

```go
registry.Register("my-custom", func(raw []byte) ([]domain.ParsedResult, error) {
    // 解析 raw → ParsedResult
    return results, nil
})
```

---

## 7. 分布式调度

### 7.1 任务全生命周期

```
┌────────┐    ┌────────┐    ┌─────────┐    ┌──────────┐
│ 用户    │───▶│ Master │───▶│ Worker  │───▶│ Master   │
│ 创建任务│    │ 入库   │    │ 执行工具 │    │ 汇聚入库 │
└────────┘    └────────┘    └─────────┘    └──────────┘

1. POST /api/v1/scans
   ScanService.CreateTask() → scan_tasks 表 (status=pending)

2. Worker 轮询 POST /api/v1/workers/tasks/claim
   Scheduler 从 pending 任务中分配
   scan_tasks: status=pending → running, worker_node_id=xxx

3. Worker 本地执行
   toolkit.Executor.RunTool()
   渲染命令模板 → 执行 → 解析输出 → []ParsedResult

4. Worker POST /api/v1/workers/tasks/:id/result
   ResultProcessor.Process():
     - 每个 ParsedResult → Upsert Asset
     - 每个 ParsedVuln  → Create Vulnerability (DB 去重)
   scan_tasks: status=completed, result_summary 更新

5. 前端 GET /api/v1/vulnerabilities → 展示
```

### 7.2 任务分配策略

```sql
-- 利用 PostgreSQL 行锁实现无冲突的任务抢占
SELECT id FROM scan_tasks
WHERE status IN ('pending', 'queued')
ORDER BY priority ASC, created_at ASC
LIMIT 1
FOR UPDATE SKIP LOCKED;
```

### 7.3 节点选择策略

```sql
-- 选择有对应工具且有空闲容量的节点
SELECT id FROM worker_nodes
WHERE status = 'online'
  AND running_tasks < max_concurrent
  AND available_tools @> '["nuclei"]'::jsonb
ORDER BY running_tasks ASC
LIMIT 1
FOR UPDATE SKIP LOCKED;
```

---

## 8. 腾讯云弹性伸缩

### 8.1 自动伸缩逻辑

```
Autoscaler (每 30s 检查)
    │
    ├─ pending_tasks > 0 ?
    │   ├─ 计算所需节点数 = ceil(pending / 5)，上限 20
    │   ├─ 当前活跃节点数 = online + provisioning
    │   └─ 差额 → createWorkerInstance()
    │        ├─ 生成 user-data 脚本（安装 Docker → 拉取 Worker 镜像 → 启动 Agent）
    │        ├─ 调用腾讯云 RunInstances (SPOTPAID 竞价实例)
    │        └─ worker_nodes 表: status=provisioning
    │
    └─ pending_tasks == 0 ?
        ├─ 查找空闲 > 10 分钟的 Spot 节点
        ├─ 调用 TerminateInstances
        └─ worker_nodes 表: status=terminating → 延迟删除
```

### 8.2 Worker 自动启动脚本

```bash
#!/bin/bash
apt-get update && apt-get install -y docker.io
systemctl start docker && systemctl enable docker
docker pull ghcr.io/vuln-glm/vuln-platform:latest
docker run -d --name vuln-worker \
  -v /opt/tools:/opt/tools:ro \
  ghcr.io/vuln-glm/vuln-platform:latest \
  /usr/local/bin/vuln-worker \
  -server http://master:8080 \
  -name auto-worker-xxx \
  -max-tasks 5
```

### 8.3 Terraform 基础设施

| 资源 | 规格 |
|------|------|
| VPC | 10.0.0.0/16 |
| Subnet | 10.0.1.0/24 |
| Security Group | 入站: 8080(API) + 22(SSH) from VPC；出站: ALL |
| Launch Configuration | Ubuntu 22.04 + SA2.MEDIUM4 + user-data |
| Auto Scaling Group | min=2, max=20 |
| Scale Up Policy | CPU > 70% 持续 5min → +2 实例 |
| Scale Down Policy | CPU < 30% 持续 10min → -1 实例 |

---

## 9. 部署方案

### 9.1 本地开发（Docker Compose）

```bash
docker compose -f deploy/docker/docker-compose.yml up -d
```

启动 7 个服务：PostgreSQL 16、Redis 7、Elasticsearch 8、NATS、Prometheus、Grafana、Server。

### 9.2 生产部署（Kubernetes + Helm）

```bash
helm install vuln-platform deploy/helm -n vuln-platform --create-namespace
```

部署两个 Deployment：
- **Server**：2 副本，HPA 2-10（CPU 70%）
- **Worker**：3 副本，HPA 2-20（CPU 60%）

### 9.3 独立 Worker 部署

```bash
# 任意 Linux 机器
go run ./cmd/worker \
  -server http://master:8080 \
  -name worker-gz-01 \
  -secret your-worker-secret \
  -max-tasks 10
```

---

## 10. 统一结果格式

所有工具的解析结果统一为 `ParsedResult`：

```json
{
  "host": "api.example.com",
  "ip": "203.0.113.50",
  "port": 443,
  "protocol": "https",
  "title": "Example API",
  "tech": ["nginx", "go", "grpc"],
  "cdn": "Cloudflare",
  "waf": "ModSecurity",
  "status_code": 200,
  "fingerprints": [{"name": "Go", "version": "1.23", "source": "httpx"}],
  "vulnerabilities": [
    {
      "template_id": "CVE-2024-1234",
      "name": "SQL Injection in /api/users",
      "severity": "critical",
      "matched_at": "https://api.example.com/api/users?id=1",
      "curl_command": "curl -X GET 'https://api.example.com/api/users?id=1%27%20OR%201%3D1'",
      "proof": "Response contains MySQL error"
    }
  ],
  "source": "nuclei"
}
```

---

## 11. 可观测性

| 组件 | 技术栈 | 说明 |
|------|--------|------|
| 日志 | Zap (JSON) | 结构化日志，包含 service/task_id/tool_name |
| 指标 | OpenTelemetry + Prometheus | HTTP 延迟、扫描计数、工具执行耗时 |
| 追踪 | OTLP → Jaeger (可选) | 请求链路追踪 |
| 监控 | Grafana | 预置 Prometheus 数据源 |

---

## 12. 安全设计

| 措施 | 说明 |
|------|------|
| 多租户隔离 | 所有查询强制 `WHERE tenant_id = ?` |
| RBAC | 用户角色：admin / operator / viewer |
| JWT 认证 | 用户 API 鉴权，24h 过期 |
| Worker 密钥 | Worker API 独立认证，不走 JWT |
| 工具沙箱 | Worker 以非 root 运行，只读文件系统 |
| SQL 参数化 | 所有 SQL 使用 `$1, $2...` 参数化查询 |
| 漏洞去重 | PostgreSQL 触发器自动去重，防止重复告警 |
| 审计日志 | 所有操作记录 audit_logs 表 |

---

## 13. 前端页面

| 页面 | 功能 |
|------|------|
| Dashboard | 资产/漏洞统计总览，严重级别分布图 |
| Assets | 资产列表 + 搜索 + 子域名发现 + HTTP 指纹 + Excel 导出 |
| Scans | 任务列表 + 创建扫描（选择类型/目标/参数）+ 进度条 + 状态色标 |
| Vulnerabilities | 漏洞列表 + 严重级别筛选 + 状态变更 + CVSS + 导出 |

---

## 14. 关键文件索引

| 文件 | 职责 |
|------|------|
| `cmd/server/main.go` | Master 入口，依赖注入 |
| `cmd/worker/main.go` | Worker 独立入口 |
| `internal/domain/*.go` | 领域模型 + 仓储接口 |
| `internal/toolkit/executor.go` | 工具执行引擎 + 7 个内置解析器 |
| `internal/master/scheduler.go` | 任务调度 + 结果接收 |
| `internal/master/node_manager.go` | 节点注册/心跳/健康检查 |
| `internal/master/result_processor.go` | 结果 → 资产/漏洞转化入库 |
| `internal/worker/agent.go` | Worker Agent（探测工具 → 注册 → 拉任务 → 执行 → 上报） |
| `internal/cloud/tencent.go` | 腾讯云 CVM 自动伸缩 |
| `internal/interfaces/api/router.go` | 路由注册（用户 API + Worker API） |
| `migrations/001_init.sql` | 核心表结构 |
| `migrations/002_tools_workers.sql` | 工具注册表 + Worker 节点表 |
| `deploy/docker/docker-compose.yml` | 本地开发环境 |
| `deploy/helm/` | K8s Helm Chart + HPA |
| `terraform/main.tf` | 腾讯云 IaC |
