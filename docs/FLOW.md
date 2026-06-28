# Vuln-GLM-1 分布式漏洞扫描平台 — 流程文档

## 目录

- [1. 系统架构概览](#1-系统架构概览)
- [2. 项目目录结构](#2-项目目录结构)
- [3. 核心数据模型](#3-核心数据模型)
- [4. 系统启动流程](#4-系统启动流程)
- [5. 认证与授权流程](#5-认证与授权流程)
- [6. Worker 注册与生命周期](#6-worker-注册与生命周期)
- [7. 扫描任务完整生命周期](#7-扫描任务完整生命周期)
- [8. 智能扫描管线 (Pipeline)](#8-智能扫描管线-pipeline)
- [9. 结果处理与资产入库](#9-结果处理与资产入库)
- [10. 工具执行引擎](#10-工具执行引擎)
- [11. API 接口参考](#11-api-接口参考)
- [12. 中间件链](#12-中间件链)
- [13. 后台守护协程](#13-后台守护协程)
- [14. 数据库迁移](#14-数据库迁移)
- [15. 配置说明](#15-配置说明)

---

## 1. 系统架构概览

```
┌─────────────────────────────────────────────────────────────────┐
│                         用户 / 前端 (SPA)                         │
└────────────────────────────┬────────────────────────────────────┘
                             │ HTTP (JWT Bearer)
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                       Master Server (Gin)                        │
│  ┌──────────┐  ┌──────────────┐  ┌──────────┐  ┌────────────┐  │
│  │  Router   │→│  Middleware  │→│ Handlers │→│  Services  │  │
│  └──────────┘  └──────────────┘  └────┬─────┘  └────────────┘  │
│                                       │                         │
│  ┌────────────┐  ┌────────────────┐  │  ┌─────────────────┐    │
│  │ Scheduler  │  │ NodeManager    │←─┘  │ ResultProcessor │    │
│  └────────────┘  └────────────────┘     └─────────────────┘    │
│  ┌──────────────────┐  ┌────────────┐  ┌────────────────────┐  │
│  │ PipelineOrchestr.│  │  Repos     │  │  Notifier          │  │
│  └──────────────────┘  └─────┬──────┘  └────────────────────┘  │
└──────────────────────────────┼──────────────────────────────────┘
                               │
                    ┌──────────┼──────────┐
                    ▼                     ▼
             ┌──────────┐          ┌──────────┐
             │PostgreSQL│          │  Redis   │
             └──────────┘          └──────────┘

        ┌────────────────── Worker 集群 ──────────────────┐
        │                                                  │
        │  ┌──────────┐  ┌──────────┐  ┌──────────┐      │
        │  │ Worker 1 │  │ Worker 2 │  │ Worker N │ ...  │
        │  │ (Agent)  │  │ (Agent)  │  │ (Agent)  │      │
        │  │ /opt/tools│  │ /opt/tools│ │ /opt/tools│     │
        │  └──────────┘  └──────────┘  └──────────┘      │
        │      ↑ HTTP Poll (X-Worker-Secret)      ↑       │
        └──────┼──────────────────────────────────┼───────┘
               │    /register, /heartbeat,         │
               │    /tasks/claim, /tasks/:id/result│
               └──────────────┬────────────────────┘
                              │
                       Master Server
              /api/v1/workers/* (WorkerAuth)
```

**核心设计模式**: Master-Worker 分布式架构，Worker 通过 HTTP 轮询模式与 Master 通信，使用 PostgreSQL `SELECT ... FOR UPDATE SKIP LOCKED` 实现任务原子认领。

---

## 2. 项目目录结构

```
vuln-glm-1/
├── cmd/
│   ├── server/main.go          # Master 入口，DI 组装所有组件
│   └── worker/main.go          # Worker 入口，启动 Agent
├── internal/
│   ├── domain/                 # 领域模型 (纯定义，无外部依赖)
│   │   ├── asset.go            # 资产模型 (domain/ip/url/subnet/service)
│   │   ├── vulnerability.go    # 漏洞模型 (severity/status/risk_score)
│   │   ├── scan_task.go        # 扫描任务模型 + 状态机
│   │   ├── worker_node.go      # Worker 节点模型 + 状态管理
│   │   ├── tool.go             # 工具定义 + ExecTemplate + BuiltinTools
│   │   ├── pipeline.go         # 扫描管线模型 + 模板
│   │   ├── parsed_result.go    # 工具输出解析结果 + ParserRegistry
│   │   ├── user.go             # 用户模型 + 角色枚举
│   │   └── repository.go       # 仓储接口定义
│   ├── application/            # 应用服务层 (业务编排)
│   │   ├── asset_service.go    # 资产服务
│   │   ├── vuln_service.go     # 漏洞服务
│   │   ├── scan_service.go     # 扫描服务
│   │   └── export_service.go   # 导出服务 (Excel/CSV)
│   ├── interfaces/api/         # 接口层 (HTTP API)
│   │   ├── router.go           # 路由注册 + 全局中间件
│   │   ├── handlers.go         # 请求处理器
│   │   ├── auth.go             # 认证处理器 (登录/注册/JWT)
│   │   └── middleware.go       # 认证/鉴权/CORS/限流/审计中间件
│   ├── master/                 # Master 核心调度
│   │   ├── scheduler.go        # 任务调度器 + 超时恢复
│   │   ├── node_manager.go     # 节点管理 + 健康检查
│   │   ├── result_processor.go # 结果处理 (资产/漏洞入库)
│   │   ├── pipeline_orchestrator.go # 多阶段管线编排
│   │   └── command_manager.go  # 远程命令管理
│   ├── worker/                 # Worker 端
│   │   └── agent.go            # Agent (注册/心跳/轮询/执行/上报)
│   ├── toolkit/                # 工具执行引擎
│   │   ├── executor.go         # 命令模板渲染 + 执行 + 输出读取
│   │   └── parsers.go          # 7种输出解析器
│   ├── infrastructure/         # 基础设施
│   │   ├── config/config.go    # 配置加载 (YAML + 环境变量)
│   │   ├── logger/logger.go    # Zap 结构化日志
│   │   ├── otel/otel.go        # OpenTelemetry + Prometheus 指标
│   │   ├── export/             # Excel/CSV 导出
│   │   ├── queue/              # 消息队列 (内存 + NATS)
│   │   ├── scanner/            # 本地扫描器 (Master 降级执行)
│   │   └── persistence/
│   │       └── postgres/       # PostgreSQL 仓储实现
│   ├── cloud/                  # 云厂商 API (腾讯云)
│   └── notification/           # Webhook 通知
├── migrations/                 # SQL 迁移脚本
├── config-local.yaml           # 本地开发配置
└── go.mod
```

---

## 3. 核心数据模型

### 3.1 用户与角色

```
UserRole: super_admin | admin | operator | viewer

权限矩阵:
  super_admin  → 全部操作 + 租户管理 + 用户管理
  admin        → 创建任务 + 管理资产/漏洞/工具 + 删除操作
  operator     → 创建/取消任务 + 查看全部数据
  viewer       → 只读查看
```

### 3.2 扫描任务状态机

```
                    ┌──────────┐
          ┌────────→│ pending  │
          │         └─────┬────┘
          │               │
          │               ▼
          │         ┌──────────┐
          │    ┌────│  queued  │◄───────┐
          │    │    └─────┬────┘        │  MarkRequeued()
          │    │          │             │  (RetryCount < 3)
          │    │          ▼             │
          │    │    ┌──────────┐   ┌────┴─────┐
          │    │    │ running  │──→│  failed   │
          │    │    └─────┬────┘   └──────────┘
          │    │          │
          │    │    ┌─────┼──────┐
          │    │    ▼     ▼      ▼
          │    │ ┌──────┐ ┌──────┐ ┌──────────┐
          │    │ │completed│ │failed│ │cancelled │
          │    │ └──────┘ └──────┘ └──────────┘
          │    │
          │    └─── MarkCancelled() ◄── 用户主动取消
          │
          └─── 超时恢复 (30min) → MarkRequeued() 或 MarkFailed()

状态转换规则 (CanTransitionTo):
  pending  → {queued, cancelled}
  queued   → {running, cancelled}
  running  → {completed, failed, cancelled}
  failed   → {queued}  (仅当 RetryCount < MaxRetryCount=3)
```

### 3.3 Worker 节点状态

```
WorkerStatus: online | offline | busy | provisioning | terminating

状态转换:
  online       → busy    (RunningTasks >= MaxConcurrent)
  busy         → online  (RunningTasks < MaxConcurrent)
  online/busy  → offline (心跳超时 > 2min)
  offline      → evicted (离线 > 30min, 从内存缓存移除)
  registering  → online  (注册成功)
  deregistering → terminating (主动下线)
```

### 3.4 扫描类型 → 工具映射

```
ScanType        →  ToolName     →  Category       →  Parser
─────────────────────────────────────────────────────────────
subdomain       →  subfinder    →  enumerator     →  subfinder
port            →  naabu        →  enumerator     →  naabu
fingerprint     →  httpx        →  fingerprint    →  httpx
http            →  httpx        →  fingerprint    →  httpx
tls             →  httpx        →  fingerprint    →  httpx
vuln            →  nuclei       →  scanner        →  nuclei
full            →  nuclei       →  scanner        →  nuclei
```

### 3.5 资产类型与来源

```
AssetType:  domain | ip | url | subnet | service
AssetSource: manual | subfinder | httpx | nuclei | fscan | naabu
AssetStatus: active | inactive | archived
```

### 3.6 漏洞严重性

```
Severity: critical | high | medium | low | info
RiskScore: critical=100, high=75, medium=50, low=25, info=5
           如果有 CVSS 分值: min(CVSS * 10, 100)
           如果 Confidence=="low": RiskScore / 2
```

---

## 4. 系统启动流程

### 4.1 Master Server 启动 (`cmd/server/main.go`)

```
main()
  │
  ├── 1. 加载配置
  │     config.Load(configPath) → YAML + 环境变量 + 默认值
  │
  ├── 2. 初始化日志
  │     logger.Init(level, format) → Zap 结构化日志
  │
  ├── 3. Gin 模式设置
  │     release → gin.ReleaseMode
  │
  ├── 4. OpenTelemetry
  │     otel.Init("vuln-platform") → Prometheus 指标导出器
  │
  ├── 5. 数据库连接
  │     postgresrepo.NewDB(cfg.Database) → 连接池 (max_open=100, max_idle=10)
  │
  ├── 6. 仓储层初始化
  │     ├── AssetRepository
  │     ├── VulnerabilityRepository
  │     ├── ScanTaskRepository
  │     ├── ToolRepository (+ InitializeBuiltin 预置 6 个工具)
  │     ├── WorkerNodeRepository
  │     ├── UserRepository
  │     ├── TenantRepository
  │     └── PipelineRepository
  │
  ├── 7. Master 组件初始化
  │     ├── Scheduler(taskRepo, workerRepo)
  │     ├── NodeManager(workerRepo)
  │     ├── Notifier()
  │     ├── ResultProcessor(assetRepo, vulnRepo, taskRepo, tenantRepo, notifier)
  │     └── PipelineOrchestrator(pipelineRepo, taskRepo)
  │
  ├── 8. 应用服务层
  │     ├── AssetService(assetRepo)
  │     ├── VulnService(vulnRepo)
  │     ├── ScanService(taskRepo, scheduler, pipelineOrch)
  │     └── ExportService(assetRepo, vulnRepo, exportDir)
  │
  ├── 9. API 层组装
  │     ├── AuthMiddleware(jwtSecret, workerSecret)
  │     ├── AuthHandler(userRepo, tenantRepo, jwtSecret, expiration)
  │     ├── Handler(所有 repo + scheduler + nodeManager + resultProcessor)
  │     └── Router(handler, authHandler, middleware)
  │
  ├── 10. 云客户端 (可选)
  │      TencentCloudClient(cfg.TencentCloud) → 如果 SecretID 非空
  │
  ├── 11. 自动检测外部 IP
  │      腾讯云元数据 → 私网 IP / 公网 IP
  │      用于 Worker 回调地址
  │
  ├── 12. 启动后台服务
  │      ├── msgQueue.Start(ctx)          # 消息队列
  │      ├── scheduler.Start(ctx)          # 任务调度器 (结果处理 + 超时恢复)
  │      ├── nodeManager.Start(ctx)        # 节点管理 (健康检查)
  │      └── autoScaler.Start(ctx)         # 自动伸缩 (如启用)
  │
  ├── 13. 注册 Prometheus 指标
  │      otel.RegisterWorkerMetrics() → active_workers, active_tasks
  │
  ├── 14. HTTP 服务启动
  │      http.Server{Addr, Handler: gin.Engine}
  │      监听 0.0.0.0:8080
  │
  └── 15. 优雅关闭
         SIGINT/SIGTERM →
         scheduler.Stop()
         nodeManager.Stop()
         msgQueue.Stop()
         otel.Shutdown()
         srv.Shutdown(timeout)
```

### 4.2 Worker 启动 (`cmd/worker/main.go`)

```
main()
  │
  ├── 1. 解析命令行参数
  │     -config    配置文件路径 (默认 config.yaml)
  │     -name      Worker 名称 (覆盖配置文件)
  │     -server    Server URL (覆盖配置文件)
  │     -secret    Worker Secret (覆盖配置文件)
  │     -max-tasks 最大并发数 (覆盖配置文件)
  │
  ├── 2. 加载配置
  │     config.Load(configPath)
  │     应用命令行覆盖
  │
  ├── 3. 创建 Agent
  │     worker.NewAgent(&cfg.Worker)
  │       ├── NewExecutor(nuclei-templates 路径)
  │       ├── 扫描 ToolsDir 目录下的工具二进制文件:
  │       │     nuclei, httpx, subfinder, naabu, fscan, xray
  │       │     对每个存在的文件调用 executor.RegisterToolPath(name, path)
  │       └── 创建信号量通道 (容量 = MaxConcurrent, 默认 5)
  │
  ├── 4. 启动 Agent (goroutine)
  │     agent.Start(ctx)
  │       │
  │       ├── a. 创建工作目录 WorkDir (/tmp/vuln-worker)
  │       │
  │       ├── b. 检测工具 detectTools()
  │       │     优先: ToolsDir 目录查找
  │       │     回退: 系统 PATH 查找
  │       │     特殊映射: httpx → pdhttpx, httpx-tool
  │       │     → 得到 AvailableTools 列表
  │       │
  │       ├── c. 注册到 Master
  │       │     POST /api/v1/workers/register
  │       │     X-Worker-Secret: <secret>
  │       │     Body: {name, ip, os_version, available_tools, max_concurrent}
  │       │     → 获得 WorkerNode (含 nodeID)
  │       │
  │       ├── d. 启动 3 个并发协程:
  │       │     ├── heartbeatLoop()   每 30s 发送心跳
  │       │     ├── taskLoop()        每 10s 轮询认领任务
  │       │     └── commandLoop()     每 5s 轮询远程命令
  │       │
  │       └── e. wg.Wait() 阻塞直到 context 取消
  │
  └── 5. 信号等待 + 优雅关闭
         SIGINT/SIGTERM → agent.Stop()
           POST /api/v1/workers/:id/deregister
```

---

## 5. 认证与授权流程

### 5.1 登录流程

```
POST /api/v1/auth/login  (限流: 10次/分钟/IP)
Body: {"username": "admin", "password": "xxx"}

  │
  ├── 1. 查找用户 (by username)
  ├── 2. 验证密码 (bcrypt.CompareHashAndPassword)
  ├── 3. 检查账号状态 (status == "active")
  ├── 4. 更新 last_login
  ├── 5. 查询所属租户信息
  ├── 6. 生成 JWT
  │     claims = {user_id, tenant_id, role, exp, iat, iss="vuln-platform"}
  │     signing = HMAC-SHA256
  │     expiration = 24h (可配置)
  │
  └── Response 200:
        {
          "token": "eyJhbGci...",
          "user_id": "uuid",
          "username": "admin",
          "role": "super_admin",
          "tenant_id": "uuid",
          "tenant_name": "默认租户"
        }
```

### 5.2 JWT 认证中间件

```
每个需要认证的请求:

  Authorization: Bearer eyJhbGci...
      │
      ├── 缺失 Header → 401 "missing authorization header"
      ├── 格式错误   → 401 "invalid authorization header format"
      ├── 签名无效   → 401 "invalid token"
      │
      └── 解析成功 → 设置 Gin Context:
            c.Set("user_id", claims.UserID)
            c.Set("tenant_id", claims.TenantID)
            c.Set("role", claims.Role)
            c.Next()
```

### 5.3 Worker 认证

```
Worker 路由 (/api/v1/workers/*):

  X-Worker-Secret: vuln-worker-secret-change-in-production
      │
      ├── Header 缺失或不匹配 → 401 "invalid worker secret"
      │
      └── 匹配 → c.Next()

注意: Worker 路由不使用 JWT，使用共享密钥 (配置文件中的 worker.secret)
```

---

## 6. Worker 注册与生命周期

### 6.1 注册流程

```
Worker                              Master
  │                                   │
  │  POST /api/v1/workers/register    │
  │  X-Worker-Secret: xxx             │
  │  {name, ip, os, tools, max_conc}  │
  │──────────────────────────────────→│
  │                                   │ NodeManager.Register()
  │                                   │   ├── 查找同名 Worker
  │                                   │   │   ├── 已存在 → 更新记录 (重新注册)
  │                                   │   │   └── 不存在 → 创建新 WorkerNode
  │                                   │   ├── 设置 status = "online"
  │                                   │   ├── 持久化到 PostgreSQL
  │                                   │   └── 写入内存缓存 nodes map
  │                                   │
  │  ← 201 {id, name, status, ...}   │
  │                                   │
```

### 6.2 心跳机制

```
Worker                              Master
  │                                   │
  │  每 30s (可配置):                  │
  │                                   │
  │  POST /api/v1/workers/:id/heartbeat
  │  X-Worker-Secret: xxx             │
  │  {cpu_usage, memory_usage,        │
  │   disk_usage, running}            │
  │──────────────────────────────────→│
  │                                   │ NodeManager.HandleHeartbeat()
  │                                   │   ├── 从缓存加载 WorkerNode
  │                                   │   ├── 更新 CPU/内存/磁盘指标
  │                                   │   ├── 更新 RunningTasks
  │                                   │   ├── 状态自动切换:
  │                                   │   │   RunningTasks >= MaxConcurrent → busy
  │                                   │   │   RunningTasks < MaxConcurrent → online
  │                                   │   └── 持久化到数据库
  │                                   │
  │  ← 200 "heartbeat received"       │
```

### 6.3 健康检查 (Master 端)

```
NodeManager.healthChecker() — 每 30s 执行一次:

  遍历所有缓存中的 Worker 节点:
    │
    ├── 最后心跳 > 2min → 标记为 offline, 持久化
    │
    └── 离线 > 30min → 从内存缓存中移除
                        (数据库记录保留，状态为 offline)
```

### 6.4 Worker 下线

```
Worker (主动下线)                   Master
  │                                   │
  │  POST /api/v1/workers/:id/deregister
  │──────────────────────────────────→│
  │                                   │ NodeManager.Deregister()
  │                                   │   ├── 标记为 terminating
  │                                   │   ├── 设置 terminated_at
  │                                   │   ├── 持久化
  │                                   │   └── 从内存缓存移除

Worker (异常掉线)                   Master
  │                                   │
  │  ✗ 心跳停止                       │
  │                                   │ healthChecker 检测到:
  │                                   │   2min 无心跳 → offline
  │                                   │   30min 离线 → 从缓存移除
```

---

## 7. 扫描任务完整生命周期

### 7.1 创建任务

```
用户 → POST /api/v1/scans (需 JWT + Operator 以上角色)
Body: {
  "name": "httpx-fingerprint-test",
  "scan_type": "fingerprint",
  "targets": ["scanme.nmap.org", "example.com"],
  "priority": 1,
  "config": {
    "timeout": 300,
    "rate_limit": 150,
    "concurrency": 25,
    "tags": ["cve"],
    "severity": ["critical", "high"]
  }
}

Handler.CreateScanTask():
  │
  ├── 1. 参数校验
  │     targets 数量 ≤ 10000
  │     每个 target 长度 ≤ 512 字符
  │     过滤私有 IP (10.x, 172.16-31.x, 192.168.x, 127.x)
  │
  ├── 2. 创建 ScanTask 对象
  │     domain.NewScanTask(tenantID, name, scanType, targets)
  │       ├── ID = uuid.New()
  │       ├── status = "pending"
  │       ├── priority = 请求值 或 5 (默认)
  │       ├── tool_name = getToolForScanType(scanType)
  │       │     fingerprint → "httpx"
  │       │     subdomain → "subfinder"
  │       │     vuln → "nuclei"
  │       │     port → "naabu"
  │       └── config = 默认值合并请求值
  │           timeout=300, rate_limit=150, concurrency=25
  │
  ├── 3. 持久化到 PostgreSQL
  │     INSERT INTO scan_tasks (...)
  │
  └── Response 201: 返回完整 task 对象
```

### 7.2 Worker 认领任务

```
Worker                              Master
  │                                   │
  │  每 10s (可配置):                  │
  │                                   │
  │  检查并发容量:                      │
  │  len(taskSem) >= cap(taskSem)?    │
  │  是 → 跳过本轮                    │
  │                                   │
  │  POST /api/v1/workers/tasks/claim │
  │  X-Worker-Secret: xxx             │
  │  {node_id: "uuid"}                │
  │──────────────────────────────────→│
  │                                   │ WorkerClaimTask()
  │                                   │   ├── 从 DB 加载 Worker 节点
  │                                   │   │   获取 AvailableTools
  │                                   │   │
  │                                   │   └── Scheduler.ClaimTask(workerID, tools)
  │                                   │       │
  │                                   │       └── taskRepo.ClaimTask()
  │                                   │           (PostgreSQL 事务)
  │                                   │           │
  │                                   │           ├── BEGIN TRANSACTION
  │                                   │           │
  │                                   │           ├── SELECT ... FROM scan_tasks
  │                                   │           │   WHERE status IN ('pending','queued')
  │                                   │           │     AND tool_name = ANY($1)
  │                                   │           │         -- $1 = Worker 的工具列表
  │                                   │           │   ORDER BY priority ASC, created_at ASC
  │                                   │           │   LIMIT 1
  │                                   │           │   FOR UPDATE SKIP LOCKED
  │                                   │           │       ↑ 原子锁，防止多 Worker 争抢
  │                                   │           │
  │                                   │           ├── UPDATE scan_tasks
  │                                   │           │   SET status='running',
  │                                   │           │       worker_node_id=$workerID,
  │                                   │           │       started_at=NOW()
  │                                   │           │   WHERE id=$taskID
  │                                   │           │
  │                                   │           └── COMMIT
  │                                   │
  │                                   │   无可用任务 → 204 No Content
  │                                   │   认领成功 → task 对象
  │  ← 200 {task} 或 204              │
  │                                   │
  │  如获得任务 → 获取信号量            │
  │  taskSem <- struct{}{}            │
  │  go executeTask(task)             │
  │                                   │
```

### 7.3 工具执行

```
executeTask(task):
  │
  ├── 1. 获取 Tool 定义
  │     getTool(task.ToolName)
  │     → 从 domain.BuiltinTools 匹配
  │     → 获得完整的 Tool 对象:
  │        ExecTemplate: 命令模板
  │        OutputParser: 解析器名称
  │        DefaultArgs:  默认参数
  │
  ├── 2. 构建 ToolExecution 上下文
  │     {task_id, tool, targets, work_dir, custom_args}
  │
  ├── 3. 设置超时
  │     timeout = task.Config.Timeout (默认 300s)
  │     context.WithTimeout(ctx, timeout)
  │
  └── 4. executor.Execute(ctx, execCtx)
        │
        ├── a. 创建工作目录
        │     /tmp/vuln-worker/<task-id>/
        │
        ├── b. 写入目标文件
        │     targets.txt (每行一个目标)
        │
        ├── c. 构建模板上下文
        │     ExecutionContext {
        │       Binary:       "/opt/tools/httpx"
        │       TargetsFile:  "/tmp/vuln-worker/<id>/targets.txt"
        │       OutputFile:   "/tmp/vuln-worker/<id>/output.json"
        │       RateLimit:    150
        │       Concurrency:  25
        │       Timeout:      300000 (ms)
        │       ...
        │     }
        │
        ├── d. 渲染命令模板
        │     Go text/template 渲染 ExecTemplate
        │     例 (httpx):
        │     /opt/tools/httpx -l targets.txt -json -o output.json \
        │       -threads 25 -timeout 300000 -sc -title \
        │       -tech-detect -cdn -tls-grab -silent
        │
        ├── e. 执行命令
        │     exec.CommandContext(ctx, "sh", "-c", cmdStr)
        │
        ├── f. 读取输出
        │     优先: output.json 文件内容
        │     回退: stdout + stderr
        │
        ├── g. 解析输出
        │     parser = registry.Get(tool.OutputParser)
        │     results = parser.Parse(raw)
        │
        └── h. 清理工作目录
              os.RemoveAll(workDir/<task-id>/)

  结果: ExecutionResult {
    Success: true,
    Results: []ParsedResult,
    Duration: 6.5s,
    ...
  }
```

### 7.4 结果上报

```
Worker                              Master
  │                                   │
  │  POST /api/v1/workers/tasks/:id/result
  │  X-Worker-Secret: xxx             │
  │  {                                │
  │    "success": true,               │
  │    "results": [...],              │
  │    "duration": 6564,              │
  │    "worker_id": "uuid"            │
  │  }                                │
  │──────────────────────────────────→│
  │                                   │ WorkerSubmitResult()
  │                                   │   │
  │                                   │   ├── [成功路径]
  │                                   │   │   ├── resultProcessor.ProcessTaskResult()
  │                                   │   │   │   ├── 资产批量入库 (BatchUpsert)
  │                                   │   │   │   ├── 漏洞去重 + 入库
  │                                   │   │   │   └── Webhook 通知 (critical/high)
  │                                   │   │   │
  │                                   │   │   ├── scheduler.SubmitResult()
  │                                   │   │   │   → resultChan → processResult()
  │                                   │   │   │     ├── task.MarkCompleted(summary)
  │                                   │   │   │     └── taskRepo.Update()
  │                                   │   │   │
  │                                   │   │   └── Pipeline 检查
  │                                   │   │       task.PipelineID != nil?
  │                                   │   │       → pipelineOrch.OnStageComplete()
  │                                   │   │
  │                                   │   └── [失败路径]
  │                                   │       ├── task.MarkFailed(error)
  │                                   │       ├── taskRepo.Update()
  │                                   │       └── pipelineOrch.OnStageFailed()
  │                                   │
  │  ← 200 "result received"          │
  │                                   │
  │  释放信号量: <-taskSem             │
```

### 7.5 超时恢复

```
Scheduler.staleRecoveryLoop() — 每 2 分钟执行:

  ├── 1. 查找运行中的任务 (status='running', 最多100个)
  │     对每个任务:
  │       运行时间 > 30min?
  │         ├── RetryCount >= 3 → MarkFailed("timeout after 30min")
  │         └── RetryCount < 3  → MarkRequeued()
  │                              → 状态回到 queued, RetryCount++
  │                              → 清空 worker_node_id, started_at
  │
  └── 2. 查找失败的任务 (status='failed', 最多50个)
        对每个任务:
          RetryCount < 3 → MarkRequeued()
```

---

## 8. 智能扫描管线 (Pipeline)

### 8.1 管线模板

```
根据输入目标类型自动选择管线模板:

IP / Subnet → PipelineTemplateIP (3 阶段):
  Stage 0: port        (naabu)    → output_key: "open_ports"
  Stage 1: fingerprint (httpx)    → output_key: "http_services"
  Stage 2: vuln        (nuclei)   → output_key: "vulns"

Domain → PipelineTemplateDomain (4 阶段):
  Stage 0: subdomain   (subfinder) → output_key: "subdomains"
  Stage 1: port        (naabu)     → output_key: "open_ports"
  Stage 2: fingerprint (httpx)     → output_key: "http_services"
  Stage 3: vuln        (nuclei)    → output_key: "vulns"

URL → PipelineTemplateURL (2 阶段):
  Stage 0: fingerprint (httpx)    → output_key: "http_services"
  Stage 1: vuln        (nuclei)   → output_key: "vulns"
```

### 8.2 管线执行流程

```
用户 → POST /api/v1/scans/smart
Body: {targets: ["nmap.org"], config: {stop_on_failure: true}}

  │
  ├── PipelineOrchestrator.CreatePipelines()
  │     ├── domain.ClassifyAssets(targets)
  │     │     按类型分组:
  │     │       IP → ["1.2.3.4", "5.6.7.8"]
  │     │       Domain → ["nmap.org"]
  │     │       URL → ["http://example.com"]
  │     │
  │     ├── 对每组创建一个 ScanPipeline
  │     │     选择对应模板
  │     │     设置 CurrentStage = 0
  │     │     第一阶段 targets = 输入目标
  │     │     status = "running"
  │     │
  │     └── 为每个管线创建 Stage 0 的 ScanTask
  │           task.PipelineID = pipeline.ID
  │           task.PipelineStage = 0
  │           task.status = "pending"
  │
  │  Worker 认领并执行 Stage 0 任务...
  │  结果上报后触发:
  │
  ├── PipelineOrchestrator.OnStageComplete()
  │     ├── 标记当前 Stage 为 completed
  │     ├── 提取下一阶段目标:
  │     │     "subdomains" → r.Host (子域名列表)
  │     │     "open_ports" → host:port (开放端口)
  │     │     "http_services" → protocol://host:port (HTTP 服务)
  │     │
  │     ├── 目标数量上限: Config.MaxTargetsPerStage
  │     │
  │     ├── 还有下一阶段?
  │     │   ├── 是 → 创建下一阶段的 ScanTask, targets = 提取结果
  │     │   └── 否 → Pipeline 完成
  │     │
  │     └── 无目标提取 → Pipeline 提前完成 (跳过剩余阶段)
  │
  └── PipelineOrchestrator.OnStageFailed()
        ├── Config.StopOnFailure == true → Pipeline 标记为 failed
        └── Config.StopOnFailure == false → 尝试用原始目标继续下一阶段
```

### 8.3 管线状态

```
PipelineStatus: pending | running | completed | failed | cancelled

阶段间数据传递示例 (Domain 管线):

  nmap.org
    │
    ├─ Stage 0: subfinder → 发现 [www.nmap.org, svn.nmap.org, ...]
    │
    ├─ Stage 1: naabu → 发现 [www.nmap.org:80, svn.nmap.org:443, ...]
    │
    ├─ Stage 2: httpx → 发现 [
    │     {host: www.nmap.org, port: 80, title: "Nmap", tech: ["Apache"]},
    │     {host: svn.nmap.org, port: 443, tech: ["nginx"]}
    │   ]
    │
    └─ Stage 3: nuclei → 发现 [
         {name: "XSS", severity: "medium", matched_at: "www.nmap.org/..."},
         ...
       ]
```

---

## 9. 结果处理与资产入库

### 9.1 ResultProcessor 流程

```
ResultProcessor.ProcessTaskResult(taskID, workerID, results)
  │
  ├── 1. 确定资产来源 (AssetSource)
  │     tool_name → source 映射:
  │       "subfinder" → AssetSourceSubfinder
  │       "httpx"     → AssetSourceHTTPX
  │       "nuclei"    → AssetSourceNuclei
  │       "naabu"     → AssetSourceNaabu
  │       "fscan"     → AssetSourceFscan
  │
  ├── 2. 资产批量入库
  │     results 按 500 个一批处理:
  │     │
  │     ├── 每个 result → ToAsset(tenantID, source) 转换:
  │     │     ParsedResult {
  │     │       Host: "scanme.nmap.org"
  │     │       IP: "45.33.32.156"
  │     │       Port: 80
  │     │       StatusCode: 200
  │     │       Title: "Go ahead and ScanMe!"
  │     │       Tech: ["Apache HTTP Server:2.4.7", "Ubuntu"]
  │     │       Fingerprints: [{Name: "Apache", Version: "2.4.7"}]
  │     │       CDN: "Cloudflare"
  │     │       TLSInfo: {Version: "1.3", ...}
  │     │     }
  │     │     →
  │     │     Asset {
  │     │       AssetType: "ip"
  │     │       Value: "scanme.nmap.org"
  │     │       Host: "scanme.nmap.org"
  │     │       IP: "45.33.32.156"
  │     │       Port: 80
  │     │       StatusCode: 200
  │     │       Title: "Go ahead and ScanMe!"
  │     │       TechStack: ["Apache HTTP Server:2.4.7", "Ubuntu"]
  │     │       Status: "active"
  │     │       Source: "httpx"
  │     │     }
  │     │
  │     ├── BatchUpsert (每批 500 个)
  │     │   成功 → 继续
  │     │   失败 → 降级为逐个 Upsert
  │     │
  │     └── Upsert 逻辑:
  │           INSERT ... ON CONFLICT (tenant_id, value, asset_type)
  │           DO UPDATE SET
  │             host = EXCLUDED.host,
  │             tech_stack = EXCLUDED.tech_stack,
  │             last_seen_at = NOW(),
  │             ...
  │
  ├── 3. 漏洞处理
  │     对每个 result.Vulnerabilities 中的漏洞:
  │     │
  │     ├── 查找关联资产 (by value/host, then by IP)
  │     │
  │     ├── processVulnerability():
  │     │     │
  │     │     ├── vulnRepo.CheckDuplicate(tenantID, assetID, templateID, matchedAt)
  │     │     │
  │     │     ├── 已存在 (去重):
  │     │     │     更新 LastSeenAt
  │     │     │     刷新 CVSS 分值
  │     │     │     重算 RiskScore
  │     │     │     vulnRepo.Update()
  │     │     │
  │     │     └── 新漏洞:
  │     │           ToVulnerability(tenantID, assetID, taskID) 转换
  │     │           CalculateRiskScore()
  │     │           vulnRepo.Create()
  │     │
  │     └── 自动计算 RiskScore:
  │           critical → 100, high → 75, medium → 50, low → 25, info → 5
  │           有 CVSS: min(CVSS * 10, 100)
  │           Confidence == "low": 分数 / 2
  │
  └── 4. Webhook 通知
        有 critical 或 high 漏洞?
        ├── 查询租户的 webhook URL
        └── POST webhook_url
            Event: "critical_vulnerability"
            Data: {task, vuln_count, critical_count, high_count}
```

---

## 10. 工具执行引擎

### 10.1 内置工具命令模板

```
nuclei:
  {{.Binary}} -l {{.TargetsFile}} -jsonl -o {{.OutputFile}} -rl {{.RateLimit}} -c {{.Concurrency}} -timeout {{.Timeout}} -silent

httpx:
  {{.Binary}} -l {{.TargetsFile}} -json -o {{.OutputFile}} -threads {{.Concurrency}} -timeout {{.Timeout}} -sc -title -tech-detect -cdn -tls-grab -silent

subfinder:
  {{.Binary}} -d {{.Domain}} -json -o {{.OutputFile}} -timeout {{.Timeout}}

naabu:
  {{.Binary}} -list {{.TargetsFile}} -json -o {{.OutputFile}} -rate {{.RateLimit}} -c {{.Concurrency}} -p {{.Ports}}

fscan:
  {{.Binary}} -hf {{.TargetsFile}} -o {{.OutputFile}} -p {{.Ports}}

xray:
  {{.Binary}} webscan --url {{.Targets}} --html-output {{.OutputFile}}.html --json-output {{.OutputFile}} --max-concurrency {{.Concurrency}}
```

### 10.2 输出解析器

| 解析器 | 输入格式 | 解析逻辑 |
|--------|----------|----------|
| NucleiParser | JSONL | 提取 host/port/protocol, 构建 ParsedVulnerability (severity, CVE, template, request/response, curl, tags, references) |
| HTTPXParser | JSONL | 提取 host/IP/port/status_code/title/webserver/tech_stack/CDN/WAF/TLS (version, JA3, cert) |
| SubfinderParser | JSONL 或纯文本 | JSONL: 提取 host; 回退: 每行作为一个域名 |
| NaabuParser | JSONL 或 host:port | JSONL: 提取 host/port; 回退: 拆分 host:port |
| FScanParser | 纯文本 + 正则 | `portRegex`: 提取 IP:port; `aliveRegex`: 提取存活主机 |
| XrayParser | JSONL | 提取 URL/plugin/severity/evidence, 构建 ParsedVulnerability |
| LinePerResultParser | 纯文本 | 每行一个结果，去掉 URL scheme 提取 host |

---

## 11. API 接口参考

### 11.1 公共接口 (无需认证)

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/v1/health` | 健康检查 |
| POST | `/api/v1/auth/login` | 登录 (限流 10/min) |
| POST | `/api/v1/auth/register` | 注册 (限流 5/min) |
| GET | `/api/v1/auth/tenants` | 公开租户列表 |
| GET | `/downloads/worker/:platform` | 下载 Worker 二进制 |

### 11.2 认证接口 (需要 JWT)

| 方法 | 路径 | 角色 | 说明 |
|------|------|------|------|
| **Dashboard** ||||
| GET | `/api/v1/dashboard/stats` | 全部 | 仪表盘统计 (资产/漏洞/任务/节点) |
| **资产** ||||
| GET | `/api/v1/assets` | 全部 | 资产列表 (支持 type/status/source/search 过滤) |
| POST | `/api/v1/assets` | 全部 | 手动创建资产 |
| GET | `/api/v1/assets/:id` | 全部 | 资产详情 |
| PUT | `/api/v1/assets/:id` | 全部 | 更新资产 |
| DELETE | `/api/v1/assets/:id` | Admin+ | 删除资产 |
| GET | `/api/v1/assets/stats` | 全部 | 资产统计 |
| POST | `/api/v1/assets/discover/subdomains` | 全部 | 触发子域名发现 |
| POST | `/api/v1/assets/fingerprint` | 全部 | 触发指纹识别 |
| **漏洞** ||||
| GET | `/api/v1/vulnerabilities` | 全部 | 漏洞列表 |
| GET | `/api/v1/vulnerabilities/:id` | 全部 | 漏洞详情 |
| PUT | `/api/v1/vulnerabilities/:id/status` | 全部 | 更新漏洞状态 |
| DELETE | `/api/v1/vulnerabilities/:id` | Admin+ | 删除漏洞 |
| GET | `/api/v1/vulnerabilities/stats` | 全部 | 漏洞统计 |
| **扫描** ||||
| GET | `/api/v1/scans` | 全部 | 任务列表 |
| POST | `/api/v1/scans` | Operator+ | 创建扫描任务 |
| GET | `/api/v1/scans/:id` | 全部 | 任务详情 |
| POST | `/api/v1/scans/:id/cancel` | Operator+ | 取消任务 |
| POST | `/api/v1/scans/batch` | Operator+ | 批量创建 (每种类型一个任务) |
| POST | `/api/v1/scans/smart` | Operator+ | 智能扫描 (创建 Pipeline) |
| **工具** ||||
| GET | `/api/v1/tools` | 全部 | 工具列表 |
| POST | `/api/v1/tools` | Admin+ | 创建自定义工具 |
| PUT | `/api/v1/tools/:id` | Admin+ | 更新工具 (不允许修改内置工具) |
| DELETE | `/api/v1/tools/:id` | Admin+ | 删除工具 |
| **节点** ||||
| GET | `/api/v1/nodes` | 全部 | Worker 节点列表 |
| GET | `/api/v1/nodes/stats` | 全部 | 节点统计 |
| **管线** ||||
| GET | `/api/v1/pipelines` | 全部 | 管线列表 |
| GET | `/api/v1/pipelines/:id` | 全部 | 管线详情 |
| POST | `/api/v1/pipelines/:id/cancel` | 全部 | 取消管线 |
| **导出** ||||
| POST | `/api/v1/exports` | 全部 | 创建导出任务 (Excel/CSV) |
| GET | `/api/v1/exports/:id/download` | 全部 | 下载导出文件 |
| **云管理** ||||
| GET | `/api/v1/cloud/instances` | 全部 | 云实例列表 |
| POST | `/api/v1/cloud/instances` | Operator+ | 创建云 Worker |
| DELETE | `/api/v1/cloud/instances/:id` | Admin+ | 销毁云实例 |
| POST | `/api/v1/cloud/exec` | Operator+ | 批量远程执行命令 |
| GET | `/api/v1/cloud/exec/:id` | Operator+ | 查询命令执行结果 |
| **管理** ||||
| GET | `/api/v1/tenants` | SuperAdmin | 租户列表 |
| POST | `/api/v1/tenants` | SuperAdmin | 创建租户 |
| GET | `/api/v1/admin/users` | SuperAdmin | 用户列表 |

### 11.3 Worker 接口 (需要 X-Worker-Secret)

| 方法 | 路径 | 说明 |
|------|------|------|
| POST | `/api/v1/workers/register` | 注册 Worker 节点 |
| POST | `/api/v1/workers/:id/deregister` | 注销 Worker 节点 |
| POST | `/api/v1/workers/:id/heartbeat` | 发送心跳 |
| POST | `/api/v1/workers/tasks/claim` | 认领任务 |
| POST | `/api/v1/workers/tasks/:id/result` | 提交任务结果 |
| POST | `/api/v1/workers/commands/poll` | 轮询远程命令 |
| POST | `/api/v1/workers/commands/:id/result` | 提交命令执行结果 |

---

## 12. 中间件链

### 12.1 全局中间件 (应用于所有请求)

```
请求 → gin.Recovery() → CORS() → MaxBodySize(10MB) → 路由处理器

CORS():
  Access-Control-Allow-Origin: <请求 Origin> 或 *
  Access-Control-Allow-Credentials: true
  Allowed Headers: Content-Type, Authorization, X-Worker-Secret, ...
  Allowed Methods: POST, GET, PUT, DELETE, PATCH, OPTIONS
  OPTIONS 请求 → 204 No Content

MaxBodySize(10MB):
  http.MaxBytesReader(w, r.Body, 10485760)
```

### 12.2 用户认证路由中间件链

```
/api/v1/* → Authenticate() → AuditLog() → RequireRole(roles...) → Handler

Authenticate():
  解析 Authorization: Bearer <token>
  JWT HMAC-SHA256 验证
  → 设置 user_id, tenant_id, role 到 Gin Context

AuditLog():
  记录写操作 (POST/PUT/DELETE) 到 audit_logs 表
  跳过 GET/OPTIONS/HEAD
  跳过 4xx/5xx 响应 (DELETE 除外)
  异步写入数据库

RequireRole(roles):
  检查 Context 中的 role 是否在允许列表中
```

### 12.3 Worker 路由中间件链

```
/api/v1/workers/* → WorkerAuth() → Handler

WorkerAuth():
  检查 X-Worker-Secret Header
  与配置的 worker.secret 比对
```

---

## 13. 后台守护协程

### 13.1 Master 端

| 协程 | 所属组件 | 频率 | 功能 |
|------|---------|------|------|
| `resultProcessor` | Scheduler | 常驻 | 监听 resultChan，更新任务状态为 completed/failed |
| `staleRecoveryLoop` | Scheduler | 每 2min | 恢复超时任务 (>30min)，重试失败任务 (RetryCount<3) |
| `healthChecker` | NodeManager | 每 30s | 检查 Worker 心跳，标记 offline，清理缓存 |
| `AutoScaler.Check` | AutoScaler | 每 30s | 根据任务队列长度自动伸缩云 Worker |
| `msgQueue.dispatch` | MemoryQueue | 常驻 | 消息分发 (SubjectTaskCreated 等) |

### 13.2 Worker 端

| 协程 | 所属组件 | 频率 | 功能 |
|------|---------|------|------|
| `heartbeatLoop` | Agent | 每 30s | 上报 CPU/内存/磁盘使用率 + 运行任务数 |
| `taskLoop` | Agent | 每 10s | 轮询认领任务，并发执行 (受信号量控制) |
| `commandLoop` | Agent | 每 5s | 轮询远程命令，执行并上报结果 |

### 13.3 Prometheus 指标

| 指标名 | 类型 | 说明 |
|--------|------|------|
| `http_requests_total` | Counter | HTTP 请求总数 (按 method/path/status) |
| `http_request_duration_seconds` | Histogram | HTTP 请求耗时 |
| `scan_total` | Counter | 扫描任务总数 |
| `tool_execution_duration_seconds` | Histogram | 工具执行耗时 |
| `active_workers` | ObservableGauge | 在线 Worker 数量 |
| `active_tasks` | ObservableGauge | 运行中任务数量 |

---

## 14. 数据库迁移

| 版本 | 文件 | 说明 |
|------|------|------|
| 001 | `001_init.sql` | 基础表: users, tenants, assets, vulnerabilities, scan_tasks, audit_logs |
| 002 | `002_tools_workers.sql` | 工具表 + Worker 节点表 |
| 003 | `003_retry_count.sql` | scan_tasks 添加 retry_count 字段 |
| 004 | `004_pipelines.sql` | 管线表 (scan_pipelines) |
| 005 | `005_architecture_v2.sql` | GIN/pg_trgm 索引, asset_relations, export_tasks, scheduled_jobs, nuclei_templates, 漏洞去重触发器 |

### 核心表关系

```
tenants ──┬── users
          ├── assets ──────┬── vulnerabilities
          │                └── asset_relations
          ├── scan_tasks ──┬── scan_pipelines
          │                └── worker_nodes
          ├── tools
          ├── export_tasks
          ├── scheduled_jobs
          └── audit_logs
```

---

## 15. 配置说明

### 15.1 配置优先级

```
命令行参数 > 环境变量 > 配置文件 > 默认值

环境变量前缀: VULN_
特殊环境变量: JWT_SECRET, WORKER_SECRET, TENCENT_SECRET_ID, TENCENT_SECRET_KEY
```

### 15.2 配置结构 (`config-local.yaml`)

```yaml
server:
  host: "0.0.0.0"           # 监听地址
  port: 8080                # 监听端口
  mode: "debug"             # gin 模式: debug/release
  read_timeout: 30s         # 读超时
  write_timeout: 30s        # 写超时
  shutdown_timeout: 10s     # 优雅关闭超时

database:
  host: "127.0.0.1"
  port: 5432
  user: "vuln"
  password: "vuln123"
  db_name: "vuln_platform"
  ssl_mode: "disable"
  max_open_conns: 100       # 最大打开连接
  max_idle_conns: 10        # 最大空闲连接
  conn_max_lifetime: 1h     # 连接最大存活时间
  conn_max_idle_time: 10m   # 空闲连接最大存活时间

redis:
  host: "localhost"
  port: 6379
  password: ""
  db: 0
  pool_size: 50
  min_idle_conn: 10

worker:
  name: "local-worker"                    # Worker 名称 (唯一标识)
  secret: "vuln-worker-secret"            # Worker 共享密钥
  server_url: "http://localhost:8080"     # Master Server 地址
  max_concurrent: 5                       # 最大并发任务数
  heartbeat_interval: 30s                 # 心跳间隔
  task_poll_interval: 10s                 # 任务轮询间隔
  tools_dir: "/opt/tools"                 # 工具二进制目录
  work_dir: "/tmp/vuln-worker"            # 工作目录

jwt:
  secret: "jwt-secret"       # JWT 签名密钥
  expiration: 24h            # Token 有效期
  issuer: "vuln-platform"    # 签发者

log:
  level: "debug"             # 日志级别: debug/info/warn/error
  format: "json"             # 日志格式: json/console
  output: "stdout"           # 输出目标
  max_size: 100              # 单文件最大 MB
  max_backups: 10            # 保留旧文件数
  max_age: 30                # 保留天数
```

---

## 附录 A: 完整请求示例

### 创建并跟踪一次扫描

```bash
# 1. 登录获取 Token
TOKEN=$(curl -s http://localhost:8080/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"admin123"}' \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")

# 2. 创建指纹扫描
TASK=$(curl -s http://localhost:8080/api/v1/scans \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "fingerprint-test",
    "scan_type": "fingerprint",
    "targets": ["scanme.nmap.org"],
    "priority": 1
  }')
TASK_ID=$(echo $TASK | python3 -c "import sys,json; print(json.load(sys.stdin)['id'])")
echo "Task ID: $TASK_ID"

# 3. 查看任务状态 (Worker 会自动认领并执行)
sleep 15
curl -s http://localhost:8080/api/v1/scans/$TASK_ID \
  -H "Authorization: Bearer $TOKEN" | python3 -m json.tool

# 4. 查看发现的资产
curl -s "http://localhost:8080/api/v1/assets?type=ip" \
  -H "Authorization: Bearer $TOKEN" | python3 -m json.tool

# 5. 查看节点统计
curl -s http://localhost:8080/api/v1/nodes/stats \
  -H "Authorization: Bearer $TOKEN" | python3 -m json.tool

# 6. 查看仪表盘
curl -s http://localhost:8080/api/v1/dashboard/stats \
  -H "Authorization: Bearer $TOKEN" | python3 -m json.tool
```

### 创建智能扫描 (Pipeline)

```bash
curl -s http://localhost:8080/api/v1/scans/smart \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "full-scan-nmap-org",
    "targets": ["nmap.org"],
    "config": {
      "stop_on_failure": false,
      "max_targets_per_stage": 500,
      "timeout": 600
    }
  }' | python3 -m json.tool
# 自动创建 4 阶段管线: subfinder → naabu → httpx → nuclei
```

---

## 附录 B: 时序图 — 单任务完整流程

```
用户          Master Server      PostgreSQL       Worker Agent      /opt/tools/
 │                │                  │                │                │
 │  POST /scans   │                  │                │                │
 │───────────────→│                  │                │                │
 │                │  INSERT task     │                │                │
 │                │  (pending)       │                │                │
 │                │─────────────────→│                │                │
 │  ← 201 task   │                  │                │                │
 │←───────────────│                  │                │                │
 │                │                  │                │                │
 │                │                  │  POST /tasks/claim              │
 │                │                  │←───────────────│                │
 │                │  SELECT FOR      │                │                │
 │                │  UPDATE SKIP     │                │                │
 │                │  LOCKED          │                │                │
 │                │─────────────────→│                │                │
 │                │  UPDATE running  │                │                │
 │                │─────────────────→│                │                │
 │                │                  │  ← 200 task    │                │
 │                │                  │───────────────→│                │
 │                │                  │                │                │
 │                │                  │                │ exec: httpx    │
 │                │                  │                │───────────────→│
 │                │                  │                │ ← exit_code=0  │
 │                │                  │                │←───────────────│
 │                │                  │                │ parse output   │
 │                │                  │                │                │
 │                │                  │  POST /result  │                │
 │                │                  │←───────────────│                │
 │                │  BatchUpsert     │                │                │
 │                │  assets          │                │                │
 │                │─────────────────→│                │                │
 │                │  Upsert vulns    │                │                │
 │                │─────────────────→│                │                │
 │                │  UPDATE task     │                │                │
 │                │  (completed)     │                │                │
 │                │─────────────────→│                │                │
 │                │                  │  ← 200 OK     │                │
 │                │                  │───────────────→│                │
 │                │                  │                │                │
 │  GET /assets   │                  │                │                │
 │───────────────→│                  │                │                │
 │                │  SELECT assets   │                │                │
 │                │─────────────────→│                │                │
 │  ← [assets]   │                  │                │                │
 │←───────────────│                  │                │                │
```
