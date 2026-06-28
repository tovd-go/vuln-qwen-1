# Vuln Platform - 分布式漏洞管理平台

分布式漏洞管理 + 资产探测 + 指纹识别 + 弹性扫描平台

## 功能特性

- **主从式架构**: Master-Worker 分布式任务调度
- **工具解耦**: 支持 Nuclei、HTTPX、Subfinder、Naabu、FScan、Xray 等工具
- **弹性伸缩**: 基于腾讯云 CVM 自动扩缩容
- **资产发现**: 子域名枚举、端口扫描、指纹识别
- **漏洞管理**: 漏洞去重、风险评估、状态跟踪
- **多租户**: 支持多租户隔离
- **RESTful API**: 完整的 API 接口

## 架构

```
Master Server (主控端)
├── 任务调度器 (Scheduler)
├── 节点管理器 (NodeManager)
├── 结果处理器 (ResultProcessor)
└── 腾讯云弹性伸缩 (AutoScaler)

Worker Agent (工作节点)
├── 工具执行引擎 (Executor)
├── 内置解析器 (Parsers)
└── 任务轮询器 (TaskPoller)
```

## 快速开始

### 前置要求

- Go 1.21+
- Docker (用于运行 PostgreSQL/Redis/NATS)
- 腾讯云密钥 (用于弹性伸缩，可选)

### 编译

```bash
# 编译 Server
go build -o vuln-server ./cmd/server

# 编译 Worker
go build -o vuln-worker ./cmd/worker
```

### 启动

#### 方式一：使用 Docker Compose (推荐)

```bash
cd deploy/docker
docker-compose up -d
```

#### 方式二：本地运行

```bash
# 启动服务 (PostgreSQL + Redis + NATS)
./scripts/start.sh

# 启动 Worker (新终端)
./scripts/worker.sh
```

### 测试 API

```bash
# 测试 API 接口
./scripts/test-api.sh
```

### 默认账号

- 用户名: `admin`
- 密码: `admin123`

## API 接口

### 认证

```
POST /api/v1/auth/login
Body: {"username": "admin", "password": "admin123"}
```

### 资产管理

```
GET    /api/v1/assets              # 资产列表
POST   /api/v1/assets              # 创建资产
GET    /api/v1/assets/:id          # 资产详情
DELETE /api/v1/assets/:id          # 删除资产
GET    /api/v1/assets/stats        # 资产统计
```

### 漏洞管理

```
GET    /api/v1/vulnerabilities             # 漏洞列表
GET    /api/v1/vulnerabilities/:id         # 漏洞详情
PUT    /api/v1/vulnerabilities/:id/status  # 更新状态
DELETE /api/v1/vulnerabilities/:id         # 删除漏洞
GET    /api/v1/vulnerabilities/stats       # 漏洞统计
```

### 扫描任务

```
GET    /api/v1/scans           # 任务列表
POST   /api/v1/scans           # 创建任务
GET    /api/v1/scans/:id       # 任务详情
POST   /api/v1/scans/:id/cancel # 取消任务
```

### 节点管理

```
GET    /api/v1/nodes       # 节点列表
GET    /api/v1/nodes/stats # 节点统计
```

## 配置

配置文件 `config.yaml`:

```yaml
server:
  host: "0.0.0.0"
  port: 8080
  mode: "debug"

database:
  host: "localhost"
  port: 5432
  user: "vuln"
  password: "vuln123"
  db_name: "vuln_platform"

redis:
  host: "localhost"
  port: 6379

cloud:
  provider: "tencent"
  tencent:
    secret_id: "YOUR_SECRET_ID"
    secret_key: "YOUR_SECRET_KEY"
    region: "ap-guangzhou"
  auto_scale:
    enabled: true
    min_workers: 2
    max_workers: 20

jwt:
  secret: "your-secret-key"
  expiration: 24h
```

## 工具支持

内置工具支持：

| 工具 | 类型 | 功能 |
|------|------|------|
| Nuclei | scanner | 漏洞扫描 |
| HTTPX | fingerprint | HTTP 指纹识别 |
| Subfinder | enumerator | 子域名枚举 |
| Naabu | enumerator | 端口扫描 |
| FScan | scanner | 综合扫描 |
| Xray | scanner | 安全检测 |

## 扫描类型

- `subdomain` - 子域名发现
- `port` - 端口扫描
- `fingerprint` - HTTP 指纹
- `vuln` - 漏洞扫描
- `full` - 全量扫描
- `dns` - DNS 探测
- `http` - HTTP 探测
- `tls` - TLS 证书
- `crawl` - 爬虫

## 数据库

### 初始化

```bash
# 创建数据库
createdb vuln_platform

# 运行迁移
psql -U vuln -d vuln_platform -f migrations/001_init.sql
psql -U vuln -d vuln_platform -f migrations/002_tools_workers.sql
```

### 表结构

- `tenants` - 租户
- `users` - 用户
- `assets` - 资产
- `vulnerabilities` - 漏洞
- `scan_tasks` - 扫描任务
- `worker_nodes` - 工作节点
- `tools` - 工具注册表
- `nuclei_templates` - Nuclei 模板

## 腾讯云配置

1. 在腾讯云控制台创建密钥
2. 配置 `config.yaml` 中的 `cloud.tencent` 部分
3. 设置 VPC 和子网 ID
4. 配置镜像 ID 和实例类型
5. 启用 `auto_scale`

## 部署

### Docker

```bash
docker build -t vuln-platform -f deploy/docker/Dockerfile .
docker run -p 8080:8080 vuln-platform server
```

### Docker Compose

```bash
cd deploy/docker
docker-compose up -d
```

### Kubernetes

```bash
helm install vuln-platform deploy/helm -n vuln-platform --create-namespace
```

## 开发

```bash
# 安装依赖
go mod download

# 运行测试
go test ./...

# 运行 linter
go vet ./...

# 格式化代码
go fmt ./...
```

## 许可证

MIT License
