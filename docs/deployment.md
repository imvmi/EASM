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

### SYN 端口发现与共享并发

- 项目策略 `port_scan_mode=auto`（默认）：全端口使用 Nmap `-sS`，Top 1000 使用 Naabu TCP Connect。可显式指定 `syn` 或 `connect`。`auto` 仅在 SYN 权限不可用时回退 Connect；显式 `syn` 或其他扫描错误直接报告失败。
- **所有项目、所有 Worker 的端口发现合计最多 2000 个并发探测额度**，同一 PostgreSQL 数据库/schema 内共享。单次申请 `port_concurrency` 默认 500、范围 1–2000，实际获得的额度可能更少。SYN 将实际额度传给 Nmap `--max-parallelism`；额度为零时等待。此上限不是 2000 个扫描进程，也不是 2000 包/秒。
- `port_rate` 独立控制每个端口扫描进程的发起速率，默认 1000/秒、范围 1–10000；多个进程的速率会相加。Naabu v2.3.3 的 Connect 扫描线程数实际取自 `-rate`（`-c` 不控制 SYN 在途探测），因此 Connect 的有效速率还会下调至已分配额度。
- 2000 额度只管理端口发现，服务识别、HTTP、TLS 仍使用各自额度。Nmap SYN 进程由端口阶段管理；`nmap_processes` 管理后续服务识别进程。
- Worker 仍以非 root 用户运行。镜像给 `/usr/bin/nmap` 配置 `cap_net_raw,cap_net_admin=eip`；Compose Worker 配套添加 `NET_RAW`、`NET_ADMIN` 并启用 init。更新需要重新构建镜像并重建 Worker。原生部署需提供对应原始套接字/抓包权限。
- 额度通过专用 PostgreSQL 会话持有，无长事务、无固定 TTL；工具退出后关闭会话释放额度。连接故障取消工具上下文，Linux 子进程设置父进程死亡信号。每个运行中或等待额度的端口任务额外占用一个数据库连接，需计入 PostgreSQL 连接容量。
- SYN 使用本批次 DNS/云入口、IP/CIDR 规则识别共享设施；命中限制的目标仅检查 80/443，明确的非共享 ALB 保留全部监听端口。Connect 另外保留 Naabu 自带 CDN/WAF 启发式检测。
- 命令证据保存 `scan_mode`、`probe_concurrency`、`probe_global_limit`、`fallback_reason`，缓存复用也保留这些字段。空结果必须有完整端口状态/汇总，缺少目标或未完成扫描不会作为成功检查点复用。
- 老策略缺少新增字段时按 `auto` 和 500 并发处理；全端口速率默认 1000，旧 Top 1000 策略沿用原 `rate`。新建扫描保存新增字段快照。

## 环境变量

| 名称 | 默认 / 用途 |
| --- | --- |
| `POSTGRES_PASSWORD` | Compose 必填，数据库密码 |
| `EASM_ADMIN_USER` / `EASM_ADMIN_PASSWORD` | 初始管理员；密码至少 12 字符 |
| `EASM_BIND` / `EASM_PORT` | Compose 对外地址与端口，127.0.0.1 / 8080 |
| `EASM_COOKIE_SECURE` | false；HTTPS 时设 true |
| `EASM_WORKERS` | 4，阶段并发槽位，允许 1–16 |
| `EASM_NMAP_PROCESSES` | 4，同一 Worker 进程内的 Nmap 服务识别子任务上限，允许 1–32；SYN 发现使用端口额度 |
| `EASM_TLS_PROCESSES` | 8，同一 Worker 进程内所有阶段共用的 tlsx 子任务上限，允许 1–64 |
| `EASM_SCREENSHOT_PROCESSES` | 1，同一 Worker 的截图浏览器实例并发，允许 1–8 |
| `DATABASE_URL` | 原生运行时数据库连接；Compose 内自动设置 |
| `EASM_LISTEN` | 原生 API 监听，默认 :8080 |
| `EASM_DATA_DIR` | 原生默认 ./data；容器 /app/data |
| `EASM_WEB_DIR` | 默认 ./web/dist |
| `EASM_RESOURCES_DIR` | 默认 ./resources |

以上四项执行资源环境变量用于首次 Worker 启动时初始化数据库配置。管理员之后在「配置 → 执行资源」调整，数据库配置优先，所有 Worker 使用同一组配置但各自独立计数。多实例总额度为各实例额度之和。

Worker 每 2 秒检查资源配置；有变更时停止领取新阶段，保持正在执行的阶段及其子任务运行，全部完成后重建额度并恢复领取。等待期间继续任务心跳、调度和状态上报；不会因降低额度而中断当前阶段。长阶段会延迟切换，可在页面查看「待应用 / 等待当前阶段完成 / 已应用」及实际额度。页面每 5 秒刷新状态，超过 15 秒未上报显示离线，仅展示最近 24 小时的实例。重启仍使用已保存配置。

配置通过管理员接口 `GET/PUT /api/execution-resources` 读取和保存，PUT 接收完整的 `workers`、`nmap_processes`、`tls_processes`、`screenshot_processes` 整数字段，以及 `stage_concurrency` 对象，包含 `passive`、`bruteforce`、`dns`、`ports`、`services`、`web`、`tls`、`risk` 八个 1–16 的整数。缺失字段、超出范围或非管理员调用被拒绝。全新 Worker 首次启动时由环境变量中的总并发初始化各阶段额度。数据保存在 `settings` 的 `execution_resources` 项，`worker_resources` 记录实际生效配置和心跳；不代表操作系统全部进程的硬上限。

阶段配额以每个 Worker 为单位独立计数，首轮与 `-feedback` 反馈轮共用。领取任务前同时检查阶段和工具额度，额度满的阶段保持待执行、不消耗尝试次数，调度器可继续领取其他类型的就绪任务。总并发 `workers` 限制已领取的阶段任务数；各阶段上限不是预留槽位，总并发全部占用时其他阶段仍需排队。端口阶段内部的提前服务 / Web / TLS 探测也占用对应阶段配额；额度不足时跳过提前探测，由正式后续阶段补做，避免端口生产者因等待阶段配额而堵塞。工具进程额度仍控制每个阶段内部的并行子任务。

例如，总并发 6、被动发现 2、字典枚举 1、DNS 2、端口 1、服务识别 2、Web 2、TLS 2，可降低耗时的字典/端口阶段同时占满槽位的概率。该示例是调参起点，不自动覆盖原有配置；不同阶段仍共享 CPU、内存、DNS 出口和网络带宽。

各项目策略单独控制工具速率、并发、阶段超时、重试、候选上限和原始输出保留天数。新项目默认阶段工具速率预算 100、并发预算 20、阶段超时 120 分钟、`service_parallelism=2`、`tls_parallelism=4`；后两项可在策略界面修改，范围分别为 1–16、1–32，提交时必填且不能为 0。

Nmap/TLS 子任务并行数同时受项目策略、Worker 进程上限、阶段速率及并发预算限制；阶段预算在子任务间向下取整分摊。多个阶段/Worker 的合并请求量仍可能增加；进程上限是每个 Worker 实例的上限，不是跨实例全局限流。**shuffledns/massdns 无原生 QPS 限制，使用并发限制；Nmap 服务探针、tlsx delay 也不构成严格的全局 QPS 保证。** 先对代表性小样本测量，再调高参数。

## 数据源、DNS 与覆盖

- 默认 subfinder 的无需 API 密钥来源；不会自动注册或购买数据源。
- 管理员可设置启用来源和排除来源。名称以 `docker compose exec worker subfinder -ls` 为准；留空沿用工具默认。
- 管理员可设置 DNS 解析器 IPv4 地址；留空使用只读挂载的 `resources/resolvers.txt`。当前适配 shuffledns v1.1.0 的可信解析器约定，使用 IPv4、固定 53 端口；可以正常查询 AAAA 记录。
- 全局配置对之后启动的阶段生效；实际来源参数与解析器文件保存在阶段证据中。项目策略在批次创建时固定。
- subfinder 没有返回结果不等于数据源成功，检查来源诊断和 stderr。免费来源限流或失效时可以排除后重试。
- CDN/共享设施可在「配置 → CDN 与共享设施」维护 CNAME 后缀及 IP/CIDR 规则，并调整端口扫描和服务识别策略；保留域名级 HTTP/TLS。该分类是启发式，不是第三方所有权认证。
- IPv6 DNS 记录始终保留；主动 IPv6 默认关闭。启用前确认 Docker/宿主机出口可用。

## 持久化与恢复

### CDN 配置与扫描快照

- 管理员接口 `GET/PUT /api/cdn-config` 管理 `cname_suffixes`、`ip_ranges`、`skip_shared_ports`、`exclude_cdn_ports`、`skip_cdn_services`。规则最多 500 条 CNAME 后缀、1000 条 IP/CIDR，自动规范化和去重，错误输入不覆盖已保存配置。
- CNAME 按完整域名后缀边界匹配，支持 `*.example.net` 输入；IP 支持 IPv4/IPv6，单个地址规范化为 /32 或 /128。空规则列表停用该类自定义识别，不影响 Naabu 自身的检测。
- 默认三个开关都开启：规则命中的共享 IP 不进入端口扫描；未被跳过的共享目标，SYN 按规则快照限制为 80/443，Connect 另外使用 Naabu 的 CDN/WAF 检测限制为 80/443；带 CDN 标记或命中共享设施规则的端点不执行 Nmap 服务识别。若希望按项目端口范围扫描已知 CDN，需要同时关闭前两个开关；服务识别是否执行由第三个开关独立控制。
- Web/TLS 不受上述跳过开关抑制，仍保留域名 Host/SNI 与后端差异；Web 也包含直接访问 IP 的结果，截图仍由项目策略控制。人工归属确认不改变这些扫描规则。
- 新扫描把全局配置保存到必填的 `scans.cdn_config`，手动、定时扫描使用同一创建路径；已有扫描及其重试保持原快照。任务详情「策略快照」展示批次配置，阶段结果包含实际配置以及跳过的共享 IP/CDN 端点预览。
- 端口流水线和 Nmap/TLS 子任务沿用同一快照；探测缓存身份包含 CDN 配置，端口缓存同时区分共享 IP 分类，避免跨根域名复用时混入另一种分类结果。

### 数据与备份

- `pgdata`：全部结构化数据、用户、调度和任务。
- `rawdata`：每个扫描 / 阶段 / 代次独立的参数、stdout、stderr 和中间文件。
- 任务租约 90 秒，心跳 5 秒；取消后通常 5 秒内终止进程组。Worker 异常退出后过期任务由新 Worker 领取。
- 过期重领或手动重试会增加代次；旧 Worker 不能提交结果。
- 同项目只允许一个活跃批次；周期触发重叠时记录跳过事件。
- 原始输出按批次策略保留，Worker 每小时清理；结构化历史不会随之删除。
- 批次按已保存依赖图重试失败/取消节点及其后代，保留成功的独立分支。保存的发现为累积证据，不因单次扫描缺失自动下线。

备份数据库：

```sh
docker compose exec -T db pg_dump -U easm easm > easm-backup.sql
```

同时备份 `rawdata` 卷以保留原始证据。升级前备份并在测试环境验证迁移；`docker compose down` 保留卷，`down -v` 会删除数据。普通更新使用 `docker compose up -d --build --wait`。

当前数据库定义直接创建完整结构，可重复初始化；已删除早期数据库补列/回填和线性批次兼容路径。本次版本通过清空测试数据卷重新部署，不支持直接接入早期结构的数据库。API/Worker 使用同一镜像。已有 `.env` 中显式设置的 `EASM_WORKERS=2` 不会随默认值自动变成 4。

调度保留项目间的 `last_dispatched_at` 公平轮转；同一项目内优先较早批次，再优先推进该批次中更早开始的根域名，根域名内部按依赖和阶段顺序执行。根域名最早阶段的 `started_at` 是持久化优先级，Worker 重启不改变推进顺序。已开始根域名的所有可领取任务被依赖、重试退避或额度阻塞时，才选择其他可执行根域名；不等待所有根域名完成同一阶段，也不让一个慢根域名阻塞其他空闲执行槽位。该策略优先提供部分根域名的完整结果，因此尚未开始的根域名可能比轮转策略更晚启动。

Worker 同时执行总并发、各阶段和 Nmap/TLS 工具额度准入，无新增环境变量。满配额阶段保持待执行，名额释放后由下一次领取继续执行；该等待计入就绪排队时间。单纯重启旧容器不会加载本地新代码，测试优化效果需要更新镜像及应用版本。

持久化探测使用 `probe_tasks`、`probe_task_attempts`、`probe_task_consumers`。成功小任务在同一扫描重试时恢复，端口/服务探测在相同参数下跨根域名复用；不同日期的扫描仍重新探测。端口阶段包含有界丰富探测流水线，可能同时运行一个端口工具和一个丰富探测调用组，调参时应结合 CPU/内存及共享进程上限。详情中的「持久化探测任务」展示实时小任务进度，资产在相应阶段提交后汇总。

## 排障

- 扫描慢：展开「扫描任务 → 阶段任务」查看最近提交的耗时。就绪排队长可评估槽位和调度；配额等待长可评估 Nmap/TLS 进程预算；扫描执行长结合工具日志定位慢目标；项目锁等待或入库写入长则评估数据库。累计工具/配额时间不能直接与墙钟耗时相加，完整提交耗时见 Worker 日志的 `finish_seconds`。
- API 健康检查 `/healthz` 验证数据库连通性；扫描工具问题在阶段错误中显示。
- 找不到前端：执行 `make web`，或重建完整镜像。
- 没有执行任务：检查 Worker 日志、根域名是否启用、项目调度时区。
- 任务为部分失败：查看具体阶段 stderr、DNS 出口和来源配置；成功阶段证据仍可查询。
- 返回地址被跳过：查看阶段 `skipped_addresses`，其中包含私网/特殊地址及 IPv6 策略限制。
- 默认端口被占用：修改 `EASM_PORT`，原生运行修改 `EASM_LISTEN`。
