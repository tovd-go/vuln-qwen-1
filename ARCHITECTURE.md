# 分布式漏洞扫描平台 — 技术架构文档

## 1. 系统概述

基于 Master-Worker 架构的分布式漏洞扫描平台，Master 负责任务调度、资产管理和 Web UI，Worker 负责执行安全扫描工具。支持多租户、弹性扩缩容（腾讯云竞价实例）、智能扫描流水线。

**技术栈**: Go / Gin / PostgreSQL / Redis / JWT / 腾讯云 SDK

---

## 2. 系统架构图

```
                          ┌──────────────┐
                          │   Web UI     │
                          │  (SPA 嵌入)  │
                          └──────┬───────┘
                                 │ HTTP
                          ┌──────▼───────┐
                          │ Master 服务器 │
                          │  (Gin API)   │
                          ├──────────────┤
                          │ Router       │── JWT Auth / RBAC / AuditLog
                          │ Handlers     │── 50 个 API 端点
                          │ Scheduler    │── 任务调度 + 过期恢复
                          │ NodeManager  │── Worker 健康检查
                          │ PipelineOrch │── 智能扫描流水线
                          │ ResultProc   │── 结果处理 + Webhook
                          │ CmdManager   │── 远程命令执行
                          │ CloudClient  │── 腾讯云 CVM 管理
                          │ AutoScaler   │── 弹性扩缩容
                          └──┬──┬──┬─────┘
                             │  │  │
                 ┌───────────┘  │  └───────────┐
                 │              │              │
          ┌──────▼───┐  ┌──────▼───┐  ┌───────▼──┐
          │PostgreSQL│  │  Redis   │  │腾讯云 CVM │
          │  (数据)  │  │ (预留)   │  │ (Worker) │
          └──────────┘  └──────────┘  └─────┬─────┘
                                             │ cloud-init
                                      ┌──────▼──────┐
                                      │ Worker Agent │
                                      │  (轮询模式)  │
                                      ├──────────────┤
                                      │ HeartbeatLoop│── 30s 心跳
                                      │ TaskLoop     │── 10s 任务轮询
                                      │ CommandLoop  │── 5s 命令轮询
                                      │ ToolExecutor │── nuclei/httpx/naabu/...
                                      └──────────────┘
```

---

## 3. 目录结构

```
vuln-glm-1/
├── cmd/
│   ├── server/main.go          # Master 服务器入口
│   └── worker/main.go          # Worker 代理入口
├── internal/
│   ├── domain/                 # 领域模型（实体、值对象、仓储接口）
│   │   ├── asset.go            # 资产（domain/ip/url/subnet/service）
│   │   ├── vulnerability.go    # 漏洞（severity/cvss/cve）
│   │   ├── scan_task.go        # 扫描任务（状态机、重试）
│   │   ├── pipeline.go         # 扫描流水线（多阶段编排）
│   │   ├── asset_classifier.go # 资产自动分类器
│   │   ├── tool.go             # 工具定义（6个内置工具）
│   │   ├── worker_node.go      # Worker 节点
│   │   ├── user.go             # 用户 + 角色
│   │   ├── tenant.go           # 租户 + 配额
│   │   ├── repository.go       # 8 个仓储接口
│   │   └── parsed_result.go    # 工具输出解析结果
│   ├── master/                 # Master 端核心逻辑
│   │   ├── scheduler.go        # 任务调度器（ClaimTask/结果处理/过期恢复）
│   │   ├── node_manager.go     # 节点管理（注册/心跳/健康检查）
│   │   ├── pipeline_orchestrator.go # 流水线编排器
│   │   ├── result_processor.go # 结果处理（资产入库/漏洞去重/Webhook）
│   │   └── command_manager.go  # 远程命令管理器
│   ├── worker/
│   │   └── agent.go            # Worker 代理（注册/心跳/任务执行/命令执行）
│   ├── cloud/
│   │   └── tencent.go          # 腾讯云 CVM 客户端 + AutoScaler
│   ├── toolkit/
│   │   ├── executor.go         # 工具执行引擎（命令模板/沙箱执行）
│   │   └── parsers.go          # 7 个工具输出解析器
│   ├── notification/
│   │   └── webhook.go          # Webhook 通知
│   ├── interfaces/api/
│   │   ├── router.go           # 路由注册（50 个端点）
│   │   ├── handlers.go         # HTTP 处理器
│   │   ├── auth.go             # JWT 认证
│   │   ├── middleware.go       # 中间件（CORS/限流/审计）
│   │   └── static/             # 嵌入式前端 SPA
│   └── infrastructure/
│       ├── config/config.go    # 配置加载（YAML + 环境变量）
│       └── persistence/
│           ├── postgres/       # PostgreSQL 仓储实现（8 个）
│           └── redis/          # Redis 客户端封装
├── migrations/                 # 数据库迁移（4 个文件）
├── deploy/docker/              # Docker 部署
│   ├── Dockerfile              # 单镜像（MODE=server/worker）
│   ├── docker-compose.yml      # 编排配置
│   └── entrypoint.sh           # 入口脚本
└── scripts/                    # 运维脚本
```

---

## 4. 数据模型

### 4.1 实体关系

```
Tenant ──1:N──> User
Tenant ──1:N──> Asset
Tenant ──1:N──> ScanTask
Tenant ──1:N──> ScanPipeline

Asset ──1:N──> Vulnerability
Asset ──self──> parent_id（域 -> 子域 -> 服务）

ScanTask ──N:1──> WorkerNode
ScanTask ──N:1──> ScanPipeline（pipeline_id + pipeline_stage）
ScanTask ──1:N──> Vulnerability（scan_task_id）
```

### 4.2 核心表

| 表 | 说明 |
|---|------|
| `tenants` | 租户：name, slug, plan, max_assets, max_workers, settings(JSONB) |
| `users` | 用户：tenant_id, username, password(bcrypt), role(super_admin/admin/operator/viewer) |
| `assets` | 资产：asset_type, value(UNIQUE/tenant), host, ip(INET), port, tech_stack(JSONB), tls_info(JSONB) |
| `vulnerabilities` | 漏洞：severity, cvss_score, cve_id, template_id, matched_at, status(open/fixed/...) |
| `scan_tasks` | 扫描任务：scan_type, status(状态机), targets(TEXT[]), tool_name, config(JSONB), pipeline_id |
| `scan_pipelines` | 流水线：input_type, input_targets(TEXT[]), stages(JSONB), current_stage |
| `worker_nodes` | Worker 节点：status, available_tools(JSONB), cpu/mem/disk, instance_id, is_spot |
| `tools` | 工具定义：exec_template, output_parser, default_args(JSONB) |
| `audit_logs` | 审计日志：按月分区，action, resource, ip_address |
| `nuclei_templates` | Nuclei 模板库 |

---

## 5. API 端点

### 5.1 认证（公开）

| 方法 | 路径 | 说明 |
|------|------|------|
| POST | `/api/v1/auth/login` | 登录获取 JWT |
| POST | `/api/v1/auth/register` | 注册 |
| GET | `/api/v1/auth/tenants` | 租户列表 |

### 5.2 资产管理（JWT 认证）

| 方法 | 路径 | 权限 |
|------|------|------|
| GET | `/api/v1/assets` | viewer |
| POST | `/api/v1/assets` | viewer |
| GET | `/api/v1/assets/:id` | viewer |
| DELETE | `/api/v1/assets/:id` | admin |
| GET | `/api/v1/assets/stats` | viewer |

### 5.3 漏洞管理

| 方法 | 路径 | 权限 |
|------|------|------|
| GET | `/api/v1/vulnerabilities` | viewer |
| GET | `/api/v1/vulnerabilities/:id` | viewer |
| PUT | `/api/v1/vulnerabilities/:id/status` | viewer |
| DELETE | `/api/v1/vulnerabilities/:id` | admin |
| GET | `/api/v1/vulnerabilities/stats` | viewer |

### 5.4 扫描任务

| 方法 | 路径 | 权限 | 说明 |
|------|------|------|------|
| GET | `/api/v1/scans` | viewer | 任务列表 |
| POST | `/api/v1/scans` | operator | 创建单个任务 |
| GET | `/api/v1/scans/:id` | viewer | 任务详情 |
| POST | `/api/v1/scans/:id/cancel` | operator | 取消任务 |
| POST | `/api/v1/scans/batch` | operator | 批量创建 |
| **POST** | **`/api/v1/scans/smart`** | **operator** | **智能扫描（自动分类+流水线）** |

### 5.5 流水线

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/v1/pipelines` | 流水线列表 |
| GET | `/api/v1/pipelines/:id` | 流水线详情（含各阶段状态） |
| POST | `/api/v1/pipelines/:id/cancel` | 取消流水线 |

### 5.6 云管理

| 方法 | 路径 | 权限 | 说明 |
|------|------|------|------|
| GET | `/api/v1/cloud/instances` | viewer | 实例列表 |
| POST | `/api/v1/cloud/instances` | operator | 启动 Worker |
| DELETE | `/api/v1/cloud/instances/:id` | admin | 终止实例 |
| POST | `/api/v1/cloud/exec` | operator | 批量执行命令 |
| GET | `/api/v1/cloud/exec/:id` | operator | 命令结果 |
| DELETE | `/api/v1/cloud/workers/:id` | admin | 销毁 Worker（实例+节点） |
| POST | `/api/v1/cloud/workers/destroy-batch` | admin | 批量销毁 |
| GET/PUT | `/api/v1/cloud/config` | super_admin | 云 API 配置 |

### 5.7 Worker API（X-Worker-Secret 认证）

| 方法 | 路径 | 说明 |
|------|------|------|
| POST | `/api/v1/workers/register` | 注册节点 |
| POST | `/api/v1/workers/:id/deregister` | 注销 |
| POST | `/api/v1/workers/:id/heartbeat` | 心跳 |
| POST | `/api/v1/workers/tasks/claim` | 领取任务 |
| POST | `/api/v1/workers/tasks/:id/result` | 提交结果 |
| POST | `/api/v1/workers/commands/poll` | 轮询命令 |
| POST | `/api/v1/workers/commands/:id/result` | 命令结果 |

---

## 6. Worker-Master 通信

### 6.1 通信模式

全部基于 HTTP 轮询，无 WebSocket/消息队列：

| 循环 | 间隔 | 端点 | 说明 |
|------|------|------|------|
| HeartbeatLoop | 30s | `POST /workers/:id/heartbeat` | CPU/内存/磁盘使用率 |
| TaskLoop | 10s | `POST /workers/tasks/claim` | `SELECT FOR UPDATE SKIP LOCKED` 原子领取 |
| CommandLoop | 5s | `POST /workers/commands/poll` | 远程 shell 命令 |

### 6.2 任务执行流程

```
Worker 启动 → 注册(POST /register) → 获取 node_id
                                    │
                    ┌───────────────┼───────────────┐
                    │               │               │
              HeartbeatLoop    TaskLoop        CommandLoop
                 30s              10s              5s
                    │               │               │
                    ▼               ▼               ▼
              发送系统指标     领取任务         领取命令
                    │               │               │
                    │         ┌─────▼─────┐    ┌───▼────┐
                    │         │有任务?     │    │有命令? │
                    │         └──┬────┬───┘    └──┬──┬──┘
                    │          是│    │否         是│  │否
                    │           ▼    │            ▼  │
                    │     执行工具   │     sh -c   │
                    │     解析输出   │     执行命令 │
                    │           │    │            │  │
                    │     提交结果   │     提交结果 │
                    │     (POST)    │     (POST)  │
                    │           │    │            │  │
                    │     ┌─────▼─────▼            │  │
                    │     │触发流水线钩子            │  │
                    │     │(如果任务属于流水线)       │  │
                    │     └───────────             │  │
                    └─────────────────────────────┘──┘
```

### 6.3 任务状态机

```
pending → queued → running → completed
                            → failed → queued（重试，max 3 次）
                            → cancelled
```

---

## 7. 智能扫描流水线

### 7.1 资产自动分类

```
输入: "example.com"       → Domain  → 4 阶段
输入: "192.168.1.1"       → IP      → 3 阶段
输入: "192.168.1.0/24"    → Subnet  → 3 阶段
输入: "http://x.com:8080" → URL     → 2 阶段
```

分类规则（优先级从高到低）：
1. 含 `://` → URL
2. 含 `/` 且 `net.ParseCIDR` 成功 → Subnet
3. `net.ParseIP` 成功 → IP
4. 匹配域名正则 → Domain

### 7.2 流水线模板

**Domain 流水线（4 阶段）**：
```
example.com
  │
  ▼ Subfinder（子域名枚举）
[sub1.example.com, sub2.example.com, ...]
  │
  ▼ Naabu（全端口扫描）
[sub1.example.com:443, sub2.example.com:80, ...]
  │
  ▼ HTTPX（HTTP 指纹识别）
[https://sub1.example.com:443 {Nginx, TLS 1.3}]
  │
  ▼ Nuclei（漏洞扫描）
[CVE-XXXX-YYYY on sub1.example.com:443]
```

**IP 流水线（3 阶段）**：`Naabu(全端口)` → `HTTPX(指纹)` → `Nuclei(漏洞)`

**URL 流水线（2 阶段）**：`HTTPX(指纹)` → `Nuclei(漏洞)`

### 7.3 结果传递机制

| 上游阶段 | 提取方式 | 下游目标 |
|----------|---------|---------|
| subfinder | `result.Host` | `["sub1.example.com", ...]` |
| naabu | `result.Host:result.Port` | `["10.0.0.1:80", "10.0.0.1:443"]` |
| httpx | `protocol://host:port` | `["https://sub1.example.com:443"]` |

### 7.4 容错机制

- `StopOnFailure: false`（默认）：某阶段失败后跳过，使用原始目标继续
- `StopOnFailure: true`：任一阶段失败则整个流水线失败
- `MaxTargetsPerStage`：限制每阶段目标数，防止目标爆炸

---

## 8. 工具执行引擎

### 8.1 内置工具（6 个）

| 工具 | 类型 | 用途 | 关键参数 |
|------|------|------|---------|
| Nuclei | scanner | 漏洞扫描 | -jsonl, -rl 150, -c 25, -timeout 300 |
| HTTPX | fingerprint | HTTP 指纹 | -json, -sc -title -tech-detect -cdn -tls-grab |
| Subfinder | enumerator | 子域名枚举 | -d {domain}, -json |
| Naabu | enumerator | 端口扫描 | -list {file}, -p 1-65535, -rate 1000 |
| FScan | scanner | 内网扫描 | -hf {file}, -p 1-65535 |
| Xray | scanner | Web 漏洞 | webscan --url {url} |

### 8.2 执行流程

```
ScanTask → ToolExecution
  │
  ├─ 创建工作目录: /tmp/vuln-worker/{task_id}/
  ├─ 写入目标文件: targets.txt
  ├─ 渲染命令模板: Go text/template
  ├─ 执行命令: exec.CommandContext("sh", "-c", cmd)
  ├─ 读取输出: output.json
  ├─ 解析输出: 对应 Parser (NucleiParser/HTTPXParser/...)
  ├─ 转换为 ParsedResult
  └─ 清理工作目录
```

---

## 9. 认证与权限

### 9.1 JWT 认证

- 算法：HS256
- Claims：`user_id`, `tenant_id`, `role`, `exp`, `iat`, `iss`
- 有效期：24 小时（可配置）

### 9.2 角色权限矩阵

| 功能 | super_admin | admin | operator | viewer |
|------|:-----------:|:-----:|:--------:|:------:|
| 创建扫描任务 | ✓ | ✓ | ✓ | ✗ |
| 删除资产/漏洞 | ✓ | ✓ | ✗ | ✗ |
| 管理用户 | ✓ | ✓ | ✗ | ✗ |
| 管理租户 | ✓ | ✗ | ✗ | ✗ |
| 云 API 配置 | ✓ | ✗ | ✗ | ✗ |
| 查看数据 | ✓ | ✓ | ✓ | ✓ |

### 9.3 多租户隔离

所有查询通过 JWT 中的 `tenant_id` 过滤，确保租户间数据隔离。

---

## 10. 部署方案

### 10.1 Docker 单镜像

```bash
# 构建（包含 server + worker + 安全工具）
docker build -t vuln-platform -f deploy/docker/Dockerfile .

# 启动 Master
docker run -e MODE=server -p 8080:8080 vuln-platform

# 启动 Worker（通过内网连接 Master）
docker run -e MODE=worker \
  -e VULN_WORKER_SERVER_URL=http://master:8080 \
  -e VULN_WORKER_SECRET=vuln-worker-secret \
  vuln-platform
```

### 10.2 Docker Compose（多 Worker 分布式）

```bash
cd deploy/docker
docker compose up -d
# 自动启动: postgres + server + 2 个 worker（可调整 replicas）
```

`docker-compose.yml` 中 Worker 服务通过 `replicas` 控制实例数：

```yaml
worker:
  environment:
    - MODE=worker
    - VULN_WORKER_SERVER_URL=http://server:8080   # 内网 DNS 直连 Master
    - VULN_WORKER_SECRET=vuln-worker-secret-change-in-production
    - VULN_WORKER_NAME=docker-worker               # 自动追加 -1, -2, ...
    - VULN_WORKER_MAXCONCURRENT=5                  # 每个 Worker 最多并行 5 个任务
  deploy:
    replicas: 2    # ← 修改此值扩展 Worker 数量
```

**扩展 Worker**：

```bash
# 动态扩容到 5 个 Worker
docker compose up -d --scale worker=5

# 或修改 docker-compose.yml 中 replicas 后重启
docker compose up -d
```

### 10.3 多 Worker 分布式架构

```
                    ┌────────────────┐
                    │  Master 服务器  │
                    │  (Scheduler)   │
                    │                │
                    │ 任务队列 (DB):  │
                    │ pending/queued │
                    └──┬──┬──┬──┬───┘
                       │  │  │  │
          ┌────────────┘  │  │  └────────────┐
          │               │  │               │
   ┌──────▼──────┐ ┌─────▼──▼─────┐ ┌───────▼──────┐
   │  Worker-1   │ │  Worker-2    │ │  Worker-N    │
   │  内网扫描组  │ │  外网扫描组   │ │  通用扫描组   │
   │  fscan,xray │ │ nuclei,httpx │ │ 全部工具     │
   │  max: 5     │ │ max: 10      │ │ max: 3       │
   └─────────────┘ └──────────────┘ └──────────────┘
```

**核心特性**：

1. **无中心协调**：Worker 之间互不通信，全部通过 Master 的 PostgreSQL 任务队列协调
2. **原子领取**：`SELECT ... FOR UPDATE SKIP LOCKED` 保证同一任务只被一个 Worker 领取
3. **工具匹配**：Worker 注册时上报可用工具列表，Master 只分配该 Worker 能执行的任务
4. **自动重试**：Worker 掉线后，其 running 任务在 30 分钟后自动重新入队（最多 3 次）
5. **弹性伸缩**：Worker 可随时启停，新 Worker 自动注册，离线 Worker 自动标记

**部署模式**：

| 模式 | 适用场景 | Worker 数量 | 部署方式 |
|------|---------|------------|---------|
| 单机开发 | 开发测试 | 1 | Docker Compose |
| 内网扫描 | 企业内网 | 3-10 | 内网服务器部署 |
| 云端弹性 | 大规模扫描 | 2-20 | 腾讯云竞价实例自动扩缩 |
| 混合部署 | 内外网兼顾 | 不限 | 内网 Worker + 云 Worker 同时注册到同一 Master |

**混合部署示例**：

```
          ┌──────────────────┐
          │  Master (云服务器) │
          │  公网 IP: 1.2.3.4 │
          └──┬──────┬────┬───┘
             │      │    │
     ┌───────┘      │    └──────────┐
     │              │               │
┌────▼────┐  ┌─────▼─────┐  ┌──────▼──────┐
│云Worker1│  │云Worker2  │  │内网Worker   │
│自动弹性  │  │自动弹性   │  │IDC机房部署   │
│nuclei   │  │nuclei    │  │fscan,xray   │
│httpx    │  │httpx     │  │(仅内网工具)  │
└─────────┘  └───────────┘  └─────────────┘
```

**配置 Worker 独立名称**（避免冲突）：

```yaml
# worker-1.yaml
worker:
  name: "cloud-worker-gz-1"
  secret: "共享密钥"
  server_url: "http://master内网IP:8080"
  max_concurrent: 5
  tools_dir: "/opt/tools"
```

```yaml
# worker-2.yaml（内网）
worker:
  name: "internal-worker-idc"
  secret: "共享密钥"
  server_url: "http://master内网IP:8080"
  max_concurrent: 3
  tools_dir: "/opt/tools"
```

### 10.4 腾讯云弹性部署

```
用户点击"启动 Worker"
  │
  ▼
Master 调用 RunInstances API（SPOTPAID 竞价实例）
  │
  ├─ 自动选择可用区（查询支持 SA2.MEDIUM4 的 zone）
  ├─ 自动选择公共镜像（Ubuntu 22.04）
  │
  ▼
cloud-init 自动配置：
  1. 下载 Worker 二进制（从 Master /downloads/worker/）
  2. 安装 nuclei/httpx/subfinder/naabu
  3. 写入配置（server_url 指向 Master 内网 IP）
  4. 注册为 systemd 服务（vuln-worker.service）
  5. 启动 Worker → 自动注册到 Master
  │
  ▼
Worker 通过内网 IP 与 Master 通信（无公网流量费用）
  │
  ▼
AutoScaler 自动管理：
  - 任务积压 → 自动扩容（最高 max_workers）
  - Worker 空闲 → 自动缩容（最低 min_workers）
  - 竞价实例被回收 → 任务自动重新入队
```

**Worker 之间完全独立**：
- 无 Worker-to-Worker 通信
- 每个 Worker 独立轮询 Master 领取任务
- 任务通过数据库 `FOR UPDATE SKIP LOCKED` 保证不会重复执行
- Worker 掉线不影响其他 Worker 继续工作

---

## 11. Server IP 自动发现

Worker 通过 `server_url` 连接 Master。Server 启动时自动检测 IP，优先使用**内网 IP**（同 VPC 通信免费）：

```
Server 启动
  │
  ├─ config.yaml 中 server_url 已配置？── 是 → 使用配置值
  │                                    └─ 否/localhost
  │
  ├─ 1. 请求腾讯云元数据获取内网 IP
  │    GET http://metadata.tencentyun.com/latest/meta-data/local-ipv4
  │    → http://10.0.1.5:8080
  │
  └─ 2. 回退到公网 IP
       GET http://metadata.tencentyun.com/latest/meta-data/public-ipv4
       → http://1.2.3.4:8080
```

Worker 启动时也有类似的 IP 发现流程（用于注册时上报自己的 IP）。

**手动指定方式**（覆盖自动检测）：

```yaml
# server 的 config.yaml
worker:
  server_url: "http://10.0.1.5:8080"  # 手动指定内网 IP
```

或环境变量：
```bash
export VULN_WORKER_SERVER_URL=http://10.0.1.5:8080
```

---

## 12. 自定义镜像构建

### 12.1 为什么自定义镜像

当前启动 Worker 的方式是 cloud-init 脚本（下载二进制 + 安装工具），需要 3-5 分钟。使用预构建的自定义镜像，Worker 启动后**秒级就绪**。

### 12.2 镜像中需要包含什么

| 类别 | 内容 | 路径 |
|------|------|------|
| Worker 二进制 | `vuln-worker` | `/usr/local/bin/vuln-worker` |
| Server 二进制 | `vuln-server` | `/usr/local/bin/vuln-server` |
| 安全工具 | nuclei, httpx, subfinder, naabu | `/opt/tools/` |
| Nuclei 模板 | nuclei-templates | `/opt/tools/nuclei-templates/` |
| 配置目录 | worker config 目录 | `/etc/vuln-worker/` |
| systemd 服务 | vuln-worker.service | `/etc/systemd/system/` |

### 12.3 构建自定义镜像步骤

**步骤 1：在腾讯云创建一台临时 CVM**（Ubuntu 22.04，与目标同地域）

**步骤 2：在临时 CVM 上执行以下脚本**

```bash
#!/bin/bash
set -e

echo "=== 1. 安装基础依赖 ==="
apt-get update -qq && apt-get install -y -qq wget unzip curl

echo "=== 2. 下载安全工具到 /opt/tools ==="
mkdir -p /opt/tools /opt/tools/nuclei-templates

cd /opt/tools

# Nuclei
wget -q -O nuclei.zip "https://github.com/projectdiscovery/nuclei/releases/latest/download/nuclei_linux_amd64.zip"
unzip -o nuclei.zip && rm -f nuclei.zip

# HTTPX
wget -q -O httpx.zip "https://github.com/projectdiscovery/httpx/releases/latest/download/httpx_linux_amd64.zip"
unzip -o httpx.zip && rm -f httpx.zip

# Subfinder
wget -q -O subfinder.zip "https://github.com/projectdiscovery/subfinder/releases/latest/download/subfinder_linux_amd64.zip"
unzip -o subfinder.zip && rm -f subfinder.zip

# Naabu
wget -q -O naabu.zip "https://github.com/projectdiscovery/naabu/releases/latest/download/naabu_linux_amd64.zip"
unzip -o naabu.zip && rm -f naabu.zip

chmod +x nuclei httpx subfinder naabu

echo "=== 3. 预下载 Nuclei 模板 ==="
/opt/tools/nuclei -update-templates 2>/dev/null || true

echo "=== 4. 下载 Server 和 Worker 二进制 ==="
# 从你的 Master 服务器下载（先启动 Master 使 /downloads/worker 可用）
# 或者直接从构建机器 scp 过来
wget -q -O /usr/local/bin/vuln-server "http://<你的Master内网IP>:8080/downloads/worker" || true
wget -q -O /usr/local/bin/vuln-worker "http://<你的Master内网IP>:8080/downloads/worker/vuln-worker-linux-amd64" || true
chmod +x /usr/local/bin/vuln-server /usr/local/bin/vuln-worker 2>/dev/null || true

echo "=== 5. 创建 systemd 服务（但不启用）==="
cat > /etc/systemd/system/vuln-worker.service << 'EOF'
[Unit]
Description=Vuln Platform Worker Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=MODE=worker
Environment=VULN_WORKER_SERVER_URL=http://MASTER_IP:8080
Environment=VULN_WORKER_SECRET=vuln-worker-secret-change-in-production
Environment=VULN_WORKER_NAME=auto-worker
Environment=VULN_WORKER_MAXCONCURRENT=5
Environment=VULN_WORKER_TOOLSDIR=/opt/tools
Environment=VULN_WORKER_WORKDIR=/tmp/vuln-worker
Environment=VULN_DATABASE_HOST=/tmp
ExecStart=/usr/local/bin/vuln-worker
Restart=always
RestartSec=10
LimitNOFILE=65536
WorkingDirectory=/tmp/vuln-worker

[Install]
WantedBy=multi-user.target
EOF

# 创建默认配置
mkdir -p /etc/vuln-worker
cat > /etc/vuln-worker/config.yaml << 'EOF'
worker:
  name: "auto-worker"
  secret: "vuln-worker-secret-change-in-production"
  server_url: "http://MASTER_IP:8080"
  max_concurrent: 5
  heartbeat_interval: 30s
  task_poll_interval: 10s
  tools_dir: "/opt/tools"
  work_dir: "/tmp/vuln-worker"
EOF

echo "=== 6. 清理 ==="
apt-get clean
rm -rf /tmp/* /var/log/* 2>/dev/null || true

echo "=== 构建完成 ==="
ls -la /opt/tools/
echo "现在去腾讯云控制台将此实例制作成自定义镜像"
```

**步骤 3：制作自定义镜像**

在腾讯云控制台：实例列表 → 选择这台临时 CVM → 更多操作 → 制作镜像 → 命名 `vuln-platform-v1`

**步骤 4：在平台中配置镜像 ID**

在 Web UI 的 "云 API 配置" 页面填写镜像 ID（如 `img-xxxxxxxx`），或在 config.yaml 中：

```yaml
cloud:
  tencent:
    image_id: "img-xxxxxxxx"  # 你的自定义镜像 ID
```

### 12.4 自定义镜像的 Worker 启动流程

使用自定义镜像后，cloud-init 脚本大大简化（不再需要下载工具）：

```
启动 CVM（使用自定义镜像）
  │
  ▼ 实例启动
  │
  ├─ systemd 自动启动 vuln-worker.service
  │   │
  │   ├─ 读取 /etc/vuln-worker/config.yaml
  │   │   server_url 已被 cloud-init 替换为 Master 内网 IP
  │   │
  │   ├─ Worker 连接 Master: POST /workers/register
  │   │   上报：name, IP, 可用工具 [nuclei,httpx,subfinder,naabu]
  │   │
  │   └─ 进入轮询循环：心跳 / 任务 / 命令
  │
  └─ Worker 就绪（约 10-20 秒）
```

---

## 13. 完整部署指南

### 13.1 方案 A：单机部署（开发/小规模）

一台服务器同时运行 Server + Worker：

```bash
# 1. 编译
go build -o vuln-server ./cmd/server
go build -o vuln-worker ./cmd/worker

# 2. 准备配置
cat > config.yaml << 'EOF'
server:
  host: "0.0.0.0"
  port: 8080
database:
  host: "/tmp"
  port: 5432
  user: "vuln"
  password: "vuln123"
  db_name: "vuln_platform"
worker:
  name: "local-worker"
  secret: "vuln-worker-secret"
  server_url: "http://127.0.0.1:8080"
  tools_dir: "/opt/tools"
  work_dir: "/tmp/vuln-worker"
  max_concurrent: 5
jwt:
  secret: "change-me"
  expiration: 24h
EOF

# 3. 启动 PostgreSQL（Docker）
docker run -d --name postgres \
  -e POSTGRES_USER=vuln -e POSTGRES_PASSWORD=vuln123 -e POSTGRES_DB=vuln_platform \
  -v $(pwd)/migrations:/docker-entrypoint-initdb.d \
  -p 5432:5432 postgres:16-alpine

# 等待 PG 就绪
sleep 5

# 4. 启动 Server（后台）
nohup ./vuln-server -config config.yaml > server.log 2>&1 &

# 5. 启动 Worker（后台）
nohup ./vuln-worker -config config.yaml > worker.log 2>&1 &

# 6. 访问 http://localhost:8080
```

### 13.2 方案 B：腾讯云分布式部署（生产）

```
┌─────────────────────────────────────────┐
│           腾讯云 VPC (ap-guangzhou)      │
│                                         │
│  ┌──────────────┐   ┌───────────────┐  │
│  │ Master 服务器 │   │ PostgreSQL    │  │
│  │ 10.0.1.5     │──▶│ 10.0.1.10    │  │
│  │ vuln-server  │   │ (云数据库或   │  │
│  │ 端口: 8080   │   │  自建 PG)     │  │
│  └──────┬───────┘   └───────────────┘  │
│         │ 内网通信                      │
│    ┌────┼────┐                          │
│    │    │    │                          │
│  ┌─▼─┐┌▼──┐┌▼──┐                      │
│  │W-1││W-2││W-N│  ← 使用自定义镜像    │
│  │自动││自动││自动│    秒级启动          │
│  └───┘└───┘└───┘                       │
└─────────────────────────────────────────┘
```

**步骤 1：准备 Master 服务器**

```bash
# 在 Master CVM 上（10.0.1.5）
# 安装 PostgreSQL
apt install -y postgresql-16
sudo -u postgres createdb vuln_platform
sudo -u postgres createuser vuln
sudo -u postgres psql -c "ALTER USER vuln WITH PASSWORD 'vuln123';"
sudo -u postgres psql -c "GRANT ALL PRIVILEGES ON DATABASE vuln_platform TO vuln;"

# 运行迁移
for f in /path/to/migrations/*.sql; do
  psql -h localhost -U vuln -d vuln_platform -f $f
done

# 编译或下载 vuln-server
go build -o vuln-server ./cmd/server

# 写配置
cat > /etc/vuln-server/config.yaml << 'EOF'
server:
  host: "0.0.0.0"
  port: 8080
database:
  host: "127.0.0.1"
  port: 5432
  user: "vuln"
  password: "vuln123"
  db_name: "vuln_platform"
cloud:
  provider: "tencent"
  tencent:
    secret_id: "你的SecretID"
    secret_key: "你的SecretKey"
    region: "ap-guangzhou"
    instance_type: "SA2.MEDIUM4"
    # zone 和 image_id 自动检测
worker:
  name: "master"
  secret: "你设定的Worker共享密钥"
  server_url: ""  # 留空，自动检测内网IP
jwt:
  secret: "你的JWT密钥"
EOF

# 启动
nohup ./vuln-server -config /etc/vuln-server/config.yaml > /var/log/vuln-server.log 2>&1 &
```

**步骤 2：Worker 自动发现 Master**

Server 启动后自动检测内网 IP（如 `10.0.1.5`），Worker 通过以下方式获取 Master 地址：

| 方式 | 说明 |
|------|------|
| **cloud-init（自动）** | Master 启动 Worker 实例时，自动注入 `server_url=http://10.0.1.5:8080` 到用户数据 |
| **环境变量** | `VULN_WORKER_SERVER_URL=http://10.0.1.5:8080` |
| **配置文件** | worker config.yaml 中 `server_url` |
| **systemd** | service 文件中 `Environment=VULN_WORKER_SERVER_URL=http://10.0.1.5:8080` |

**步骤 3：通过 Web UI 启动 Worker**

1. 浏览器访问 `http://10.0.1.5:8080`
2. 登录 → 云服务器页面 → 配置云 API（SecretID/SecretKey）
3. 点击 "启动 Worker" → 自动创建 CVM 实例
4. Worker 使用自定义镜像启动 → 秒级注册到 Master
5. Dashboard 中可以看到新节点上线

**步骤 4：通过 CLI 启动 Worker（手动）**

在任意一台同 VPC 的 CVM 上：

```bash
# 下载 Worker 二进制（从 Master）
wget -O /usr/local/bin/vuln-worker http://10.0.1.5:8080/downloads/worker/vuln-worker-linux-amd64
chmod +x /usr/local/bin/vuln-worker

# 直接运行（无需配置文件）
VULN_WORKER_SERVER_URL=http://10.0.1.5:8080 \
VULN_WORKER_SECRET=vuln-worker-secret \
VULN_WORKER_NAME=manual-worker-1 \
VULN_WORKER_MAXCONCURRENT=5 \
VULN_WORKER_TOOLSDIR=/opt/tools \
vuln-worker
```

### 13.3 方案 C：Docker Compose 分布式

```bash
# 在 Master 服务器上
cd deploy/docker

# 编辑 .env 配置
cat > .env << 'EOF'
TENCENT_SECRET_ID=你的ID
TENCENT_SECRET_KEY=你的KEY
EOF

# 启动（包含 PG + Server + 2 Workers）
docker compose up -d

# 扩展到 10 个 Worker
docker compose up -d --scale worker=10
```

---

## 14. 监控与运维

| 功能 | 实现 |
|------|------|
| Worker 健康检查 | NodeManager 30s 轮询，2min 无心跳标记 offline |
| 过期任务恢复 | Scheduler 2min 轮询，>30min 的 running 任务自动重试 |
| 审计日志 | 所有写操作记录到 audit_logs 表（按月分区） |
| Webhook 通知 | Critical/High 漏洞自动推送到租户配置的 Webhook URL |
| Dashboard | 资产/漏洞/任务/节点统计概览 |
