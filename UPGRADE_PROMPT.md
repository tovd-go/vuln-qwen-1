# Vuln-GLM-1 项目优化提示词

## 一、项目概述

vuln-glm-1 是一个分布式漏洞扫描平台，采用 Master-Worker 架构，支持多租户、自动扩缩容、智能流水线扫描。

**技术栈：**
- 后端：Go 1.25 / Gin / PostgreSQL (sqlx) / Redis / NATS JetStream
- 前端：Vue 3 / Element Plus / TypeScript / Vite
- 云服务：腾讯云 CVM SDK（自动扩缩容 Worker 节点）
- 工具链：fscan（端口扫描）、afrog（漏洞扫描+指纹识别）、xray（Web扫描）

**核心架构：**
- `cmd/server/main.go` — 服务端入口，协调所有组件
- `cmd/worker/main.go` — Worker 入口
- `internal/master/` — 调度器、节点管理、流水线编排、结果处理、命令管理
- `internal/worker/agent.go` — Worker Agent：注册、心跳、任务轮询、命令执行、Server URL动态发现
- `internal/cloud/tencent.go` — 腾讯云 CVM 操作：创建实例、UserData 云初始化、AutoScaler
- `internal/domain/` — 领域模型：ScanTask、Tool、WorkerNode、Pipeline、Asset、Vulnerability、Tenant、User
- `internal/interfaces/api/` — Gin HTTP API（handlers.go 3055行、router.go、auth.go）
- `internal/toolkit/` — 工具执行器 + 输出解析器（nuclei/fscan/xray/afrog JSON/TXT/HTML parser）
- `internal/application/` — 业务服务层（ScanService、AssetService、VulnService、ExportService）
- `internal/infrastructure/` — 配置、数据库、队列、日志、OTel、Scanner
- `web/` — Vue 3 前端，输出到 `internal/interfaces/api/static/dist`（Go embed 嵌入）

---

## 二、最近完成的变更

### 变更1：竞价实例 → 按量付费

**问题：** 竞价实例（SPOTPAID）频繁售罄，AutoScaler 无法创建 Worker。

**改动：**
- `internal/cloud/tencent.go` — `LaunchWorker` 和 `LaunchWorkerInRegion`：删除 `InstanceChargeType = "SPOTPAID"`，删除 `InstanceMarketOptions` 整块配置
- `internal/infrastructure/config/config.go` — `TencentConfig` struct 删除 `SpotMaxPrice` 字段，`setDefaults` 删除 SpotMaxPrice 默认值
- `internal/interfaces/api/handlers.go` — 删除 API 中所有 `SpotMaxPrice`/`spot_max_price` 字段（GetCloudConfig 响应、UpdateCloudConfig 请求结构体、persistCloudConfig 格式字符串）

### 变更2：Worker 动态发现 Server URL

**问题：** Server IP 经常变化，Worker 断连后需要手动重新配置。

**方案：** Worker 每30秒读取 `/etc/vuln-worker/server_url` 文件，内容变化时自动更新连接地址。`apiCall()` 每次都从 `a.cfg.ServerURL` 读取地址，所以更新配置即刻生效，无需重连。

**改动：**
- `internal/infrastructure/config/config.go` — `WorkerConfig` struct 新增 `ServerURLFile string` 字段
- `internal/worker/agent.go` — `Agent` struct 新增 `serverURLFile string`；`NewAgent` 保存 `cfg.ServerURLFile`；`Start` 中 `wg.Add(4)` 启动新 goroutine `serverURLWatchLoop`；新增 `serverURLWatchLoop(ctx)` 和 `checkServerURLFile()` 方法
- `internal/cloud/tencent.go` — `buildWorkerUserData`：config.yaml 新增 `server_url_file: "/etc/vuln-worker/server_url"`；新增 `echo "$MASTER" > /etc/vuln-worker/server_url`

### 变更3：禁用 nuclei，只用 afrog

**问题：** nuclei 扫描耗时长、结果不稳定，afrog 可完全替代。

**改动（7个文件）：**
- `internal/domain/scan_task.go` — `GetToolForTargets()`：所有 `return "nuclei"` → `return "afrog"`（约7处）
- `internal/domain/tool.go` — nuclei builtin tool `Enabled: false`
- `internal/domain/pipeline.go` — 3个 PipelineTemplate 中 `ScanTypeVuln` 的 tool 从 `"nuclei"` → `"afrog"`
- `internal/interfaces/api/handlers.go` — 双扫描工具从 `[]string{"nuclei", "afrog"}` → `[]string{"afrog"}`（两处）
- `internal/worker/agent.go` — toolPaths 删除 nuclei，allTools 列表删除 `"nuclei"`
- `internal/infrastructure/scanner/local_scanner.go` — toolPaths 删除 nuclei（但还有 `"nuclei"` 行需清理）
- `internal/cloud/tencent.go` — cloud-init 下载列表从 `nuclei fscan xray afrog` → `fscan xray afrog`

---

## 三、历史修复记录

以下是之前迭代中修复的 bug，供参考（避免回退）：

1. **pq.StringArray 替代 json.Unmarshal** — PostgreSQL text[] 列（vulnerability.tags, vulnerability.references）不能用 json.Unmarshal 解析，改为 `pq.StringArray` 扫描
2. **parseTenantID/parseID 替代 uuid.MustParse** — API handlers 中 uuid.MustParse 会在非法输入时 panic，改为安全的 parseTenantID/parseID 返回错误
3. **前端报告显示 iframe→srcdoc** — 报告页面用 iframe 加载 HTML 报告，改为 srcdoc 内嵌方式避免跨域问题
4. **fscan 只扫描 IP/CIDR** — GetToolForTargets 中有 URL 的 port scan 应返回 afrog 而非 fscan
5. **cloud-init tools_dir 路径** — 从 `/opt/vuln-platform/tools` 改为 `/opt/tools`（与镜像一致）
6. **excel导出修复** — `ScanTasksToExcel` 的 `excelize.BufferOption` 不存在，改为 `WriteToBuffer()`；export_service.go 中 timeToStr 调用指针参数修复
7. **租户隔离** — 多处 API 查询缺少 tenant_id 过滤，已修复
8. **路径遍历防护** — 报告下载接口添加路径校验

---

## 四、当前架构问题 & 优化建议方向

### 4.1 代码结构问题

1. **handlers.go 过于臃肿（3055行）** — 所有 API handler 在一个文件，建议拆分为：
   - `asset_handler.go`、`vuln_handler.go`、`scan_handler.go`、`worker_handler.go`、`cloud_handler.go`、`auth_handler.go`、`pipeline_handler.go`、`project_handler.go`、`export_handler.go`
   - 共享逻辑提取到 service 层

2. **domain 层混杂业务逻辑** — `scan_task.go` 中 `GetToolForTargets` 和 `ClassifyTarget` 是策略选择逻辑，应提取为独立的 ToolSelector service；pipeline 模板硬编码在 domain 包，应可配置化

3. **toolkit executor 模板引擎简陋** — `ExecTemplate` 用 Go text/template 但只支持少量变量（Binary, TargetsFile, OutputFile, RateLimit, Timeout, Concurrency, Ports, Targets），缺少：
   - 环境变量注入
   - 条件分支（if tags specified, add -tags flag）
   - 参数校验和安全过滤
   - 进度回调机制

4. **缺少单元测试和集成测试** — 全项目无 _test.go 文件

5. **错误处理不一致** — 部分 handler 直接 panic/MustParse，部分返回结构化错误；建议统一 ErrorResponse 格式

### 4.2 架构优化建议

1. **消息队列改造** — 当前 `queue.NewMemoryQueue()` 是内存实现，应改用 Redis Stream 或 NATS JetStream 实现持久化，避免 server 重启丢失任务状态

2. **Worker 注册和心跳** — 当前 HTTP polling（10s task poll, 30s heartbeat, 5s command poll），建议改为 WebSocket 或 gRPC 双向流，减少延迟和带宽

3. **结果处理解耦** — `result_processor.go` 在 master 包中直接操作 repo，应通过 service 层或事件驱动

4. **配置管理** — cloud config 通过 handler `persistCloudConfig` 保存为 YAML 文件，缺少版本控制和回滚能力；建议改用 DB 存储 + 环境变量覆盖

5. **local_scanner.go 仍有 nuclei 残留** — toolPaths map 中 `"nuclei"` 行应删除

6. **handlers.go 注释残留** — line 584 和 2612 注释仍提到 "nuclei"，应更新

### 4.3 功能增强方向

1. **扫描结果复用** — 相同目标的扫描结果应能关联和对比（diff view）
2. **实时进度推送** — 扫描进度应通过 SSE/WebSocket 推送到前端
3. **报告模板化** — 支持自定义报告模板和导出格式（PDF、Markdown）
4. **API 文档** — 添加 Swagger/OpenAPI 规范
5. **权限精细化** — 当前只有 admin/operator/viewer 三级，应支持项目级别权限控制
6. **扫描策略配置化** — ToolSelector 和 PipelineTemplate 应从 DB/config 读取，而非硬编码
7. **通知渠道扩展** — 当前只有 webhook，应支持邮件、飞书、企业微信等

### 4.4 安全优化

1. **Worker Secret** — 当前硬编码 `vuln-worker-secret-change-in-production`，应支持动态更新和 TLS
2. **JWT Secret** — 同上，应从环境变量强制读取
3. **SQL 注入** — sqlx 的 `Queryx` + fmt.Sprintf 有潜在风险，应改用参数化查询
4. **命令执行** — `pollAndExecCommand` 中 `exec.CommandContext("sh", "-c", cmd.Command)` 直接执行远程命令，需添加白名单或沙箱机制

---

## 五、部署信息

**Server：** 110.42.225.241（腾讯云广州）
- SSH: `ssh -i /home/kali/Desktop/vulnpt.pem ubuntu@110.42.225.241`
- Server路径: `/opt/vuln-platform/`（vuln-server、config/、tools/）
- Systemd: `vuln-server.service`
- 数据库: PostgreSQL `vuln_platform`（localhost:5432）

**Worker 镜像：** img-nnyx27he（基于 118.195.140.9 的自定义镜像）
- Worker路径: `/opt/vuln-platform/vuln-worker`、`/usr/local/bin/vuln-worker`
- 配置: `/etc/vuln-worker/config.yaml`
- 工具: `/opt/tools/`（fscan、afrog、xray）
- Systemd: `vuln-worker.service`
- SSH密码: VulnWorker@2024

**关键配置：**
- Worker Secret: `vuln-worker-secret-change-in-production`
- JWT Secret: 配置文件中设定
- AutoScaler: pay-per-use（按量付费），不再是竞价实例
- Server URL动态发现: `/etc/vuln-worker/server_url`

---

## 六、文件清单（核心文件）

| 文件 | 行数 | 说明 |
|------|------|------|
| `internal/interfaces/api/handlers.go` | 3055 | API handler（需要拆分） |
| `internal/interfaces/api/router.go` | ~200 | 路由定义 |
| `internal/interfaces/api/auth.go` | ~200 | JWT认证中间件 |
| `internal/cloud/tencent.go` | ~800 | 腾讯云CVM + AutoScaler + UserData |
| `internal/worker/agent.go` | ~730 | Worker Agent核心逻辑 |
| `internal/domain/scan_task.go` | 314 | ScanTask + GetToolForTargets |
| `internal/domain/tool.go` | 123 | Tool定义 + BuiltinTools |
| `internal/domain/pipeline.go` | 119 | Pipeline模板 |
| `internal/domain/vulnerability.go` | ~150 | Vulnerability模型 |
| `internal/domain/asset.go` | ~100 | Asset模型 |
| `internal/domain/worker_node.go` | ~80 | WorkerNode模型 |
| `internal/master/scheduler.go` | ~200 | 任务调度 |
| `internal/master/node_manager.go` | ~200 | Worker节点管理 |
| `internal/master/pipeline_orchestrator.go` | ~200 | Pipeline编排 |
| `internal/master/result_processor.go` | ~300 | 结果处理 |
| `internal/toolkit/executor.go` | ~200 | 工具执行器 |
| `internal/toolkit/parsers.go` | ~400 | 输出解析器 |
| `internal/infrastructure/config/config.go` | 284 | 配置结构 |
| `cmd/server/main.go` | 235 | Server入口 |
| `cmd/worker/main.go` | ~50 | Worker入口 |
| `web/src/` | 43个Vue/TS文件 | Vue 3前端 |

---

## 七、待清理项

1. `internal/infrastructure/scanner/local_scanner.go:19` — `"nuclei"` toolPath 行仍在
2. `internal/interfaces/api/handlers.go:584,2612` — 注释仍提到 "nuclei"
3. `internal/interfaces/api/handlers.go:1845` — `"nuclei": true` 在 tool availability map 中
4. 全项目无 git 仓库，无版本管理
5. 全项目无测试文件

---

将以上内容作为上下文提供给优化模型，告知其任务为：**对 vuln-glm-1 项目进行架构优化、代码质量提升和功能增强**，重点方向见第四节。