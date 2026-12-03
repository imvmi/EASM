# 部署与运维

## 单机 Compose

目标环境为 32 GB 内存 Linux 服务器，CPU 与磁盘按真实扫描规模测量调整。镜像支持构建机原生 amd64 / arm64；本轮实际验证的是 arm64。

```sh
cp .env.example .env
# 设置随机数据库密码、管理员初始密码与端口
docker compose up -d --build --wait
docker compose ps
docker compose logs --tail=100 api worker
```

默认只绑定 `127.0.0.1:8080`，通过 SSH 隧道或内网反向代理访问。需要其他绑定地址时设置 `EASM_BIND`；HTTPS 反向代理部署时设置 `EASM_COOKIE_SECURE=true`。API 与前端必须同源，代理须保留 Host。

API 首次启动自动建表、导入默认字典并创建管理员。数据库已有用户时不会用环境变量重置密码；在界面中修改账号。Worker 等待 API 健康检查成功后启动。调度器在 Worker 内运行，因此仅运行 API 不会执行扫描或定时任务。

## 环境变量

| 名称 | 默认 / 用途 |
| --- | --- |
| `POSTGRES_PASSWORD` | Compose 必填，数据库密码 |
| `EASM_ADMIN_USER` / `EASM_ADMIN_PASSWORD` | 初始管理员；密码至少 12 字符 |
| `EASM_BIND` / `EASM_PORT` | Compose 对外地址与端口，127.0.0.1 / 8080 |
| `EASM_COOKIE_SECURE` | false；HTTPS 时设 true |
| `EASM_WORKERS` | 2，阶段并发槽位，允许 1–16 |
| `DATABASE_URL` | 原生运行时数据库连接；Compose 内自动设置 |
| `EASM_LISTEN` | 原生 API 监听，默认 :8080 |
| `EASM_DATA_DIR` | 原生默认 ./data；容器 /app/data |
| `EASM_WEB_DIR` | 默认 ./web/dist |
| `EASM_RESOURCES_DIR` | 默认 ./resources |

各项目策略单独控制工具速率、并发、阶段超时、重试、候选上限和原始输出保留天数。默认两阶段并发、每工具速率 100、并发 20、阶段超时 120 分钟；这不是整个系统的合并 QPS 上限。**shuffledns/massdns 无原生 QPS 限制，使用并发限制；massdns 的 `-i` 是重试间隔，不是限速参数。** 先对代表性小样本测量，再调高参数。

## 数据源、DNS 与覆盖

- 默认 subfinder 的无需 API 密钥来源；不会自动注册或购买数据源。
- 管理员可设置启用来源和排除来源。名称以 `docker compose exec worker subfinder -ls` 为准；留空沿用工具默认。
- 管理员可设置 DNS 解析器 IPv4 地址；留空使用只读挂载的 `resources/resolvers.txt`。当前适配 shuffledns v1.1.0 的可信解析器约定，使用 IPv4、固定 53 端口；可以正常查询 AAAA 记录。
- 全局配置对之后启动的阶段生效；实际来源参数与解析器文件保存在阶段证据中。项目策略在批次创建时固定。
- subfinder 没有返回结果不等于数据源成功，检查来源诊断和 stderr。免费来源限流或失效时可以排除后重试。
- CDN/共享设施依靠 CNAME 分类与 naabu CDN 排除；保留域名级 HTTP/TLS。该分类是启发式，不是第三方所有权认证。
- IPv6 DNS 记录始终保留；主动 IPv6 默认关闭。启用前确认 Docker/宿主机出口可用。

## 持久化与恢复

- `pgdata`：全部结构化数据、用户、调度和任务。
- `rawdata`：每个扫描 / 阶段 / 代次独立的参数、stdout、stderr 和中间文件。
- 任务租约 90 秒，心跳 5 秒；取消后通常 5 秒内终止进程组。Worker 异常退出后过期任务由新 Worker 领取。
- 过期重领或手动重试会增加代次；旧 Worker 不能提交结果。
- 同项目只允许一个活跃批次；周期触发重叠时记录跳过事件。
- 原始输出按批次策略保留，Worker 每小时清理；结构化历史不会随之删除。
- 重试保留成功的前置阶段，从失败/取消的位置重跑后续阶段；保存的发现为累积证据，不因单次扫描缺失自动下线。

备份数据库：

```sh
docker compose exec -T db pg_dump -U easm easm > easm-backup.sql
```

同时备份 `rawdata` 卷以保留原始证据。升级前备份并在测试环境验证迁移；`docker compose down` 保留卷，`down -v` 会删除数据。普通更新使用 `docker compose up -d --build --wait`。

## 排障

- API 健康检查 `/healthz` 验证数据库连通性；扫描工具问题在阶段错误中显示。
- 找不到前端：执行 `make web`，或重建完整镜像。
- 没有执行任务：检查 Worker 日志、根域名是否启用、项目调度时区。
- 任务为部分失败：查看具体阶段 stderr、DNS 出口和来源配置；成功阶段证据仍可查询。
- 返回地址被跳过：查看阶段 `skipped_addresses`，其中包含私网/特殊地址及 IPv6 策略限制。
- 默认端口被占用：修改 `EASM_PORT`，原生运行修改 `EASM_LISTEN`。
