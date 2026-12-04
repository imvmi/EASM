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
| `EASM_WORKERS` | 4，阶段并发槽位，允许 1–16 |
| `EASM_NMAP_PROCESSES` | 4，同一 Worker 进程内所有阶段共用的 Nmap 子任务上限，允许 1–32 |
| `EASM_TLS_PROCESSES` | 8，同一 Worker 进程内所有阶段共用的 tlsx 子任务上限，允许 1–64 |
| `DATABASE_URL` | 原生运行时数据库连接；Compose 内自动设置 |
| `EASM_LISTEN` | 原生 API 监听，默认 :8080 |
| `EASM_DATA_DIR` | 原生默认 ./data；容器 /app/data |
| `EASM_WEB_DIR` | 默认 ./web/dist |
| `EASM_RESOURCES_DIR` | 默认 ./resources |

各项目策略单独控制工具速率、并发、阶段超时、重试、候选上限和原始输出保留天数。新项目默认阶段工具速率预算 100、并发预算 20、阶段超时 120 分钟、`service_parallelism=2`、`tls_parallelism=4`；后两项可在策略界面修改，范围分别为 1–16、1–32。旧策略中缺失或为 0 的子任务并行数按 1 执行，编辑保存可显式提高。

Nmap/TLS 子任务并行数同时受项目策略、Worker 进程上限、阶段速率及并发预算限制；阶段预算在子任务间向下取整分摊。多个阶段/Worker 的合并请求量仍可能增加；进程上限是每个 Worker 实例的上限，不是跨实例全局限流。**shuffledns/massdns 无原生 QPS 限制，使用并发限制；Nmap 服务探针、tlsx delay 也不构成严格的全局 QPS 保证。** 先对代表性小样本测量，再调高参数。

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
- 新批次按依赖图重试失败/取消节点及其后代，保留成功的独立分支；旧批次仍从失败位置重跑线性下游。保存的发现为累积证据，不因单次扫描缺失自动下线。

备份数据库：

```sh
docker compose exec -T db pg_dump -U easm easm > easm-backup.sql
```

同时备份 `rawdata` 卷以保留原始证据。升级前备份并在测试环境验证迁移；`docker compose down` 保留卷，`down -v` 会删除数据。普通更新使用 `docker compose up -d --build --wait`。

本次并行版本包含数据库迁移：旧批次保留线性图，新建批次采用依赖图。部署时应在既有扫描完成后统一升级 API/Worker，避免旧 Worker 与新观测代次字段混用。已有 `.env` 中显式设置的 `EASM_WORKERS=2` 不会随默认值自动变成 4。

调度优化增加项目和根域名的 `last_dispatched_at` 游标列，通过现有幂等迁移创建；升级代码需要先完成对应迁移。Worker 自动启用项目/根域名轮转及 Nmap/TLS 容量准入，无新增环境变量。满配额阶段会保持待执行状态，名额释放后由下一次领取继续执行；该等待计入就绪排队时间。单纯重启旧容器不会加载本地新代码，测试优化效果需要更新镜像及应用版本。

持久化探测版本迁移到 schema 3，新增 `probe_tasks`、`probe_task_attempts`、`probe_task_consumers`。成功小任务在同一扫描重试时恢复，端口/服务探测在相同参数下跨根域名复用；不同日期的扫描仍重新探测。端口阶段包含有界丰富探测流水线，可能同时运行一个端口工具和一个丰富探测调用组，调参时应结合 CPU/内存及共享进程上限。详情中的「持久化探测任务」展示实时小任务进度，资产在相应阶段提交后汇总。

## 排障

- 扫描慢：展开「扫描任务 → 阶段任务」查看最近提交的耗时。就绪排队长可评估槽位和调度；配额等待长可评估 Nmap/TLS 进程预算；扫描执行长结合工具日志定位慢目标；项目锁等待或入库写入长则评估数据库。累计工具/配额时间不能直接与墙钟耗时相加，完整提交耗时见 Worker 日志的 `finish_seconds`。
- API 健康检查 `/healthz` 验证数据库连通性；扫描工具问题在阶段错误中显示。
- 找不到前端：执行 `make web`，或重建完整镜像。
- 没有执行任务：检查 Worker 日志、根域名是否启用、项目调度时区。
- 任务为部分失败：查看具体阶段 stderr、DNS 出口和来源配置；成功阶段证据仍可查询。
- 返回地址被跳过：查看阶段 `skipped_addresses`，其中包含私网/特殊地址及 IPv6 策略限制。
- 默认端口被占用：修改 `EASM_PORT`，原生运行修改 `EASM_LISTEN`。
