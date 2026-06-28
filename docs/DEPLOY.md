# Vuln-GLM-1 部署指南

## 目录

- [部署方式概览](#部署方式概览)
- [方式一：本地直接部署](#方式一本地直接部署)
- [方式二：Docker Compose 部署](#方式二docker-compose-部署)
- [方式三：远程服务器部署](#方式三远程服务器部署)
- [工具安装](#工具安装)
- [配置详解](#配置详解)
- [验证与测试](#验证与测试)
- [运维操作](#运维操作)
- [常见问题](#常见问题)

---

## 部署方式概览

| 方式 | 适用场景 | 复杂度 |
|------|---------|--------|
| 本地直接部署 | 开发调试、Kali 本地测试 | 低 |
| Docker Compose | 单机生产、快速体验 | 中 |
| 远程服务器部署 | 生产环境、多节点 | 高 |

**系统要求:**
- OS: Linux (推荐 Ubuntu 22.04+ / Kali)
- Go: 1.21+
- PostgreSQL: 14+
- Redis: 6+
- 内存: Server 512MB+ / Worker 1GB+ (取决于扫描工具)
- 磁盘: 2GB+ (工具 + 模板)

---

## 方式一：本地直接部署

### 1. 安装依赖

```bash
# PostgreSQL
sudo apt install -y postgresql postgresql-contrib

# Redis
sudo apt install -y redis-server

# Go (如果没有)
sudo apt install -y golang-go
# 或从 https://go.dev/dl/ 下载最新版
```

### 2. 配置数据库

```bash
# 创建数据库用户和库
sudo -u postgres psql <<'SQL'
CREATE USER vuln WITH PASSWORD 'vuln123';
CREATE DATABASE vuln_platform OWNER vuln;
GRANT ALL PRIVILEGES ON DATABASE vuln_platform TO vuln;
SQL

# 启动 Redis
sudo systemctl enable redis-server
sudo systemctl start redis-server
```

### 3. 初始化数据库

```bash
cd /path/to/vuln-glm-1

# 按顺序执行迁移
PGPASSWORD=vuln123 psql -h 127.0.0.1 -U vuln -d vuln_platform \
  -f migrations/001_init.sql
PGPASSWORD=vuln123 psql -h 127.0.0.1 -U vuln -d vuln_platform \
  -f migrations/002_tools_workers.sql
PGPASSWORD=vuln123 psql -h 127.0.0.1 -U vuln -d vuln_platform \
  -f migrations/003_retry_count.sql
PGPASSWORD=vuln123 psql -h 127.0.0.1 -U vuln -d vuln_platform \
  -f migrations/004_pipelines.sql
PGPASSWORD=vuln123 psql -h 127.0.0.1 -U vuln -d vuln_platform \
  -f migrations/005_architecture_v2.sql
```

> 初始化后默认管理员账号: `admin` / `admin123`

### 4. 准备配置文件

```bash
cp config-local.yaml config.yaml
```

编辑 `config.yaml`，确认以下关键字段:

```yaml
database:
  host: "127.0.0.1"
  port: 5432
  user: "vuln"
  password: "vuln123"
  db_name: "vuln_platform"

worker:
  tools_dir: "/opt/tools"       # 工具存放目录
  server_url: "http://localhost:8080"

jwt:
  secret: "修改为一个随机字符串"    # 生产环境必须修改
```

### 5. 安装扫描工具

```bash
# 创建工具目录
sudo mkdir -p /opt/tools
sudo chown $(whoami):$(whoami) /opt/tools

# 下载 ProjectDiscovery 工具
cd /tmp

## httpx
wget -q -O httpx.zip "https://github.com/projectdiscovery/httpx/releases/latest/download/httpx_linux_amd64.zip"
unzip -o httpx.zip httpx && mv httpx /opt/tools/ && rm httpx.zip

## subfinder
wget -q -O subfinder.zip "https://github.com/projectdiscovery/subfinder/releases/latest/download/subfinder_linux_amd64.zip"
unzip -o subfinder.zip subfinder && mv subfinder /opt/tools/ && rm subfinder.zip

## naabu
wget -q -O naabu.zip "https://github.com/projectdiscovery/naabu/releases/latest/download/naabu_linux_amd64.zip"
unzip -o naabu.zip naabu && mv naabu /opt/tools/ && rm naabu.zip

## nuclei
wget -q -O nuclei.zip "https://github.com/projectdiscovery/nuclei/releases/latest/download/nuclei_linux_amd64.zip"
unzip -o nuclei.zip nuclei && mv nuclei /opt/tools/ && rm nuclei.zip

# 设置执行权限
chmod +x /opt/tools/*

# 下载 nuclei 漏洞模板
mkdir -p /opt/tools/nuclei-templates
/opt/tools/nuclei -update-templates -template-directory /opt/tools/nuclei-templates

# 验证
ls -la /opt/tools/
```

### 6. 编译

```bash
cd /path/to/vuln-glm-1

go build -o vuln-server ./cmd/server/
go build -o vuln-worker ./cmd/worker/
```

### 7. 启动

```bash
# 启动 Server (后台)
nohup ./vuln-server -config config.yaml > /tmp/vuln-server.log 2>&1 &
echo "Server PID: $!"

# 等待 Server 就绪
sleep 2
curl -s http://localhost:8080/api/v1/health
# 期望输出: {"status":"ok","timestamp":...}

# 启动 Worker (后台)
nohup ./vuln-worker -config config.yaml > /tmp/vuln-worker.log 2>&1 &
echo "Worker PID: $!"

# 验证 Worker 注册成功
sleep 3
grep "Worker registered" /tmp/vuln-worker.log
```

### 8. 快捷启动脚本

项目提供了 `scripts/start.sh` 和 `scripts/worker.sh`:

```bash
# 一键启动 (使用 Docker 运行 PG + Redis + NATS，然后启动 Server)
./scripts/start.sh

# 新终端启动 Worker
./scripts/worker.sh
```

---

## 方式二：Docker Compose 部署

### 1. 项目已内置 Dockerfile 和 docker-compose

```
deploy/docker/
├── Dockerfile           # 多阶段构建 (Go build + Alpine runtime)
├── docker-compose.yaml  # Server + Worker + PostgreSQL
└── entrypoint.sh        # 根据 MODE 环境变量选择 server/worker
```

### 2. 一键启动

```bash
cd deploy/docker

# 启动所有服务 (PostgreSQL + Server + 2个 Worker)
docker compose up -d --build

# 查看日志
docker compose logs -f server
docker compose logs -f worker

# 查看运行状态
docker compose ps
```

### 3. 自定义配置

编辑 `deploy/docker/docker-compose.yaml`:

```yaml
# 调整 Worker 副本数
worker:
  deploy:
    replicas: 3    # 默认 2，按需调整

# 添加环境变量覆盖
server:
  environment:
    - VULN_JWT_SECRET=your-random-secret-here
    - VULN_WORKER_SECRET=your-worker-secret-here
```

### 4. 数据持久化

```bash
# PostgreSQL 数据卷
docker volume ls | grep postgres

# 备份数据
docker exec vuln-postgres pg_dump -U vuln vuln_platform > backup.sql

# 恢复数据
docker exec -i vuln-postgres psql -U vuln -d vuln_platform < backup.sql
```

### 5. 停止服务

```bash
cd deploy/docker
docker compose down          # 停止，保留数据
docker compose down -v       # 停止并删除数据卷
```

---

## 方式三：远程服务器部署

以部署到 Ubuntu 服务器为例。

### 1. 在本地编译

```bash
# 交叉编译 Linux amd64
cd /path/to/vuln-glm-1

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -ldflags="-s -w" -o vuln-server-linux ./cmd/server/

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -ldflags="-s -w" -o vuln-worker-linux ./cmd/worker/
```

### 2. 传输文件到服务器

```bash
SERVER="ubuntu@your-server-ip"

# 创建目录
ssh $SERVER "sudo mkdir -p /opt/vuln-platform/{config,migrations,tools} && sudo chown -R \$(whoami) /opt/vuln-platform"

# 传输二进制
scp vuln-server-linux $SERVER:/opt/vuln-platform/vuln-server
scp vuln-worker-linux $SERVER:/opt/vuln-platform/vuln-worker

# 传输配置和迁移
scp config-local.yaml $SERVER:/opt/vuln-platform/config/config.yaml
scp migrations/*.sql $SERVER:/opt/vuln-platform/migrations/

ssh $SERVER "chmod +x /opt/vuln-platform/vuln-server /opt/vuln-platform/vuln-worker"
```

### 3. 服务器上安装依赖

```bash
ssh $SERVER

# PostgreSQL
sudo apt update
sudo apt install -y postgresql postgresql-contrib redis-server

# 创建数据库
sudo -u postgres psql <<'SQL'
CREATE USER vuln WITH PASSWORD 'vuln123';
CREATE DATABASE vuln_platform OWNER vuln;
SQL

# 初始化
cd /opt/vuln-platform
PGPASSWORD=vuln123 psql -h 127.0.0.1 -U vuln -d vuln_platform \
  -f migrations/001_init.sql
PGPASSWORD=vuln123 psql -h 127.0.0.1 -U vuln -d vuln_platform \
  -f migrations/002_tools_workers.sql
PGPASSWORD=vuln123 psql -h 127.0.0.1 -U vuln -d vuln_platform \
  -f migrations/003_retry_count.sql
PGPASSWORD=vuln123 psql -h 127.0.0.1 -U vuln -d vuln_platform \
  -f migrations/004_pipelines.sql
PGPASSWORD=vuln123 psql -h 127.0.0.1 -U vuln -d vuln_platform \
  -f migrations/005_architecture_v2.sql
```

### 4. 修改服务器配置

```bash
# 编辑 config.yaml
# 关键修改:
#   worker.server_url: 改为服务器公网 IP，如 "http://110.42.225.241:8080"
#   jwt.secret: 生成随机字符串
#   worker.secret: 生成随机字符串
```

### 5. 安装工具到服务器

```bash
ssh $SERVER

sudo mkdir -p /opt/vuln-platform/tools
cd /opt/vuln-platform/tools

# 下载工具 (根据网络情况选择)
wget -q -O httpx.zip "https://github.com/projectdiscovery/httpx/releases/latest/download/httpx_linux_amd64.zip"
unzip -o httpx.zip httpx && rm httpx.zip

wget -q -O nuclei.zip "https://github.com/projectdiscovery/nuclei/releases/latest/download/nuclei_linux_amd64.zip"
unzip -o nuclei.zip nuclei && rm nuclei.zip

wget -q -O subfinder.zip "https://github.com/projectdiscovery/subfinder/releases/latest/download/subfinder_linux_amd64.zip"
unzip -o subfinder.zip subfinder && rm subfinder.zip

wget -q -O naabu.zip "https://github.com/projectdiscovery/naabu/releases/latest/download/naabu_linux_amd64.zip"
unzip -o naabu.zip naabu && rm naabu.zip

chmod +x *
mkdir -p nuclei-templates
./nuclei -update-templates -template-directory nuclei-templates
```

### 6. 创建 systemd 服务

```bash
# Server 服务
sudo tee /etc/systemd/system/vuln-server.service <<'EOF'
[Unit]
Description=Vuln Platform Server
After=network.target postgresql.service redis-server.service
Requires=postgresql.service redis-server.service

[Service]
Type=simple
User=ubuntu
WorkingDirectory=/opt/vuln-platform
ExecStart=/opt/vuln-platform/vuln-server -config /opt/vuln-platform/config/config.yaml
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

# Worker 服务
sudo tee /etc/systemd/system/vuln-worker.service <<'EOF'
[Unit]
Description=Vuln Platform Worker
After=network.target vuln-server.service

[Service]
Type=simple
User=ubuntu
WorkingDirectory=/opt/vuln-platform
ExecStart=/opt/vuln-platform/vuln-worker -config /opt/vuln-platform/config/config.yaml
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

# 启动
sudo systemctl daemon-reload
sudo systemctl enable vuln-server vuln-worker
sudo systemctl start vuln-server
sleep 3
sudo systemctl start vuln-worker

# 查看状态
sudo systemctl status vuln-server
sudo systemctl status vuln-worker

# 查看日志
sudo journalctl -u vuln-server -f
sudo journalctl -u vuln-worker -f
```

### 7. 多 Worker 节点部署

在不同机器上部署 Worker，指向同一个 Master:

```bash
# Worker 机器上只需 vuln-worker 二进制和工具
# 不需要 PostgreSQL / Redis

# 使用命令行参数覆盖配置
./vuln-worker \
  -config config.yaml \
  -name "worker-node-2" \
  -server "http://110.42.225.241:8080" \
  -secret "vuln-worker-secret-change-in-production" \
  -max-tasks 10
```

---

## 工具安装

### 支持的工具列表

| 工具 | 功能 | 必须 | 安装来源 |
|------|------|------|---------|
| nuclei | 漏洞扫描 | 推荐 | github.com/projectdiscovery/nuclei |
| httpx | HTTP 指纹识别 | 推荐 | github.com/projectdiscovery/httpx |
| subfinder | 子域名枚举 | 可选 | github.com/projectdiscovery/subfinder |
| naabu | 端口扫描 | 可选 | github.com/projectdiscovery/naabu |
| fscan | 内网扫描 | 可选 | github.com/shadow1ng/fscan |
| xray | 漏洞扫描 | 可选 | github.com/chaitin/xray |

### 工具检测逻辑

Worker 启动时按以下顺序检测工具:

1. **优先查找**: `{tools_dir}/{tool_name}` (如 `/opt/tools/nuclei`)
2. **回退查找**: 系统 PATH 中的同名二进制
3. **别名查找** (仅 httpx): `pdhttpx`, `httpx-tool`

只有被检测到的工具才会注册到 Master，Master 只会分配该 Worker 能执行的任务。

### nuclei 模板

```bash
# 下载最新模板到工具目录
mkdir -p /opt/tools/nuclei-templates
/opt/tools/nuclei -update-templates -template-directory /opt/tools/nuclei-templates

# 模板目录会传递给 Executor，但不影响 nuclei 自动查找
# nuclei 默认在 ~/.config/nuclei/templates 下查找
```

---

## 配置详解

### 环境变量覆盖

配置支持通过环境变量覆盖，前缀为 `VULN_`:

```bash
# 数据库
export VULN_DATABASE_HOST=postgres
export VULN_DATABASE_PASSWORD=secret

# JWT 和 Worker 密钥 (优先级最高)
export JWT_SECRET=random-64-char-string
export WORKER_SECRET=random-64-char-string

# 腾讯云
export TENCENT_SECRET_ID=AKIDxxxxx
export TENCENT_SECRET_KEY=xxxxxxxx
```

### 生产环境安全检查清单

```yaml
# 必须修改的配置项
jwt:
  secret: "生成64位随机字符串"       # openssl rand -hex 32

worker:
  secret: "生成64位随机字符串"       # openssl rand -hex 32

server:
  mode: "release"                   # 关闭 debug 模式

database:
  password: "使用强密码"
  ssl_mode: "require"               # 启用 SSL

log:
  level: "info"                     # 生产环境用 info
  format: "json"
```

### 多 Worker 场景配置

```yaml
# Worker 1 (高性能机器)
worker:
  name: "worker-high-perf"
  max_concurrent: 10                # 并发任务数
  task_poll_interval: 5s            # 更快轮询
  tools_dir: "/opt/tools"

# Worker 2 (普通机器)
worker:
  name: "worker-standard"
  max_concurrent: 3
  task_poll_interval: 10s
  tools_dir: "/opt/tools"
```

---

## 验证与测试

### 1. 基础健康检查

```bash
# Server 健康
curl -s http://localhost:8080/api/v1/health
# {"status":"ok","timestamp":1778686529}

# 数据库连接
PGPASSWORD=vuln123 psql -h 127.0.0.1 -U vuln -d vuln_platform -c "SELECT 1"

# Redis 连接
redis-cli ping
```

### 2. 登录测试

```bash
TOKEN=$(curl -s http://localhost:8080/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"admin123"}' \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")

echo "Token: ${TOKEN:0:30}..."
```

### 3. Worker 状态检查

```bash
# 查看注册的 Worker
curl -s http://localhost:8080/api/v1/nodes/stats \
  -H "Authorization: Bearer $TOKEN" | python3 -m json.tool

# 期望输出类似:
# {"total": 1, "online": 1, "busy": 0, ...}
```

### 4. 端到端扫描测试

```bash
# 创建指纹扫描
curl -s http://localhost:8080/api/v1/scans \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "deploy-test",
    "scan_type": "fingerprint",
    "targets": ["scanme.nmap.org"],
    "priority": 1
  }' | python3 -c "import sys,json; d=json.load(sys.stdin); print(f'Task: {d[\"id\"]}, status: {d[\"status\"]}')"

# 等待执行 (约15-30秒)
sleep 20

# 检查资产
curl -s "http://localhost:8080/api/v1/assets" \
  -H "Authorization: Bearer $TOKEN" \
  | python3 -c "import sys,json; d=json.load(sys.stdin); print(f'Assets: {len(d.get(\"data\",[]))}')"
```

### 5. 仪表盘

```bash
curl -s http://localhost:8080/api/v1/dashboard/stats \
  -H "Authorization: Bearer $TOKEN" | python3 -m json.tool
```

---

## 运维操作

### 查看日志

```bash
# 直接部署
tail -f /tmp/vuln-server.log
tail -f /tmp/vuln-worker.log

# systemd
sudo journalctl -u vuln-server -f --since "10 min ago"
sudo journalctl -u vuln-worker -f --since "10 min ago"

# Docker
docker compose logs -f server --tail 100
docker compose logs -f worker --tail 100
```

### 重启服务

```bash
# 直接部署
kill $(pgrep vuln-server) && sleep 2 && nohup ./vuln-server -config config.yaml > /tmp/vuln-server.log 2>&1 &
kill $(pgrep vuln-worker) && sleep 2 && nohup ./vuln-worker -config config.yaml > /tmp/vuln-worker.log 2>&1 &

# systemd
sudo systemctl restart vuln-server
sudo systemctl restart vuln-worker

# Docker
docker compose restart server
docker compose restart worker
```

### 扩缩 Worker

```bash
# Docker: 调整副本数
docker compose up -d --scale worker=5

# 手动启动更多 Worker (不同机器或同机器不同名称)
./vuln-worker -config config.yaml -name "worker-2" -max-tasks 10 &
./vuln-worker -config config.yaml -name "worker-3" -max-tasks 5 &
```

### 数据库维护

```bash
# 备份
PGPASSWORD=vuln123 pg_dump -h 127.0.0.1 -U vuln vuln_platform > backup_$(date +%Y%m%d).sql

# 恢复
PGPASSWORD=vuln123 psql -h 127.0.0.1 -U vuln -d vuln_platform < backup.sql

# 清理旧数据 (超过 30 天的已完成任务)
PGPASSWORD=vuln123 psql -h 127.0.0.1 -U vuln -d vuln_platform -c \
  "DELETE FROM scan_tasks WHERE status IN ('completed','failed','cancelled') AND created_at < NOW() - INTERVAL '30 days'"

# 重置 Worker 节点 (维护用)
PGPASSWORD=vuln123 psql -h 127.0.0.1 -U vuln -d vuln_platform -c \
  "DELETE FROM scan_tasks WHERE status IN ('pending','queued','running'); DELETE FROM worker_nodes;"
```

### 监控指标

```bash
# Prometheus 端点
curl -s http://localhost:8080/metrics
```

---

## 常见问题

### Q: Worker 启动后没有注册成功

```bash
# 检查 Worker 日志
cat /tmp/vuln-worker.log

# 常见原因:
# 1. Server 未启动或不可达
curl -s http://localhost:8080/api/v1/health

# 2. Worker Secret 不匹配
#    config.yaml 中 worker.secret 必须与 Server 端一致

# 3. 网络不通
#    如果 Worker 在远程，确认 server_url 指向 Server 的可达地址
```

### Q: Worker 注册成功但任务不被认领

```bash
# 检查 Worker 注册的工具列表
PGPASSWORD=vuln123 psql -h 127.0.0.1 -U vuln -d vuln_platform -c \
  "SELECT name, available_tools FROM worker_nodes;"

# 检查任务的 tool_name 是否在 Worker 的 available_tools 中
PGPASSWORD=vuln123 psql -h 127.0.0.1 -U vuln -d vuln_platform -c \
  "SELECT name, tool_name, status FROM scan_tasks;"

# 常见原因:
# 1. 工具二进制不在 tools_dir 中
#    Worker 日志应显示: "Detected tools on disk: [nuclei httpx ...]"
#    如果列表为空，检查 /opt/tools/ 目录

# 2. 任务 tool_name 与 Worker 工具不匹配
#    如任务需要 "nuclei" 但 Worker 只注册了 "httpx"
```

### Q: httpx 执行失败 (exit code 2)

```bash
# 检查 httpx 是否是 ProjectDiscovery 版本
file /opt/tools/httpx
# 应该是: ELF 64-bit LSB executable

# 如果是 Python 的 httpx (APT 安装的 python3-httpx):
# /usr/bin/httpx 是 Python 脚本，不是安全扫描工具
# 解决: 下载 PD 版本到 /opt/tools/
```

### Q: 数据库连接失败

```bash
# 检查 PostgreSQL 状态
pg_isready -h 127.0.0.1 -p 5432

# 检查连接
PGPASSWORD=vuln123 psql -h 127.0.0.1 -U vuln -d vuln_platform -c "SELECT 1"

# 常见原因:
# 1. pg_hba.conf 未允许密码认证
#    确保 host all all 127.0.0.1/32 md5
# 2. PostgreSQL 未监听
#    检查 postgresql.conf: listen_addresses = 'localhost'
```

### Q: nuclei 扫描非常慢

```bash
# nuclei 首次运行需要下载模板 (~100MB)
# 后续运行会快很多

# 减少扫描范围 (只扫特定标签)
curl -s http://localhost:8080/api/v1/scans \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "quick-vuln",
    "scan_type": "vuln",
    "targets": ["scanme.nmap.org"],
    "config": {
      "tags": ["cve"],
      "severity": ["critical", "high"],
      "timeout": 120
    }
  }'
```
