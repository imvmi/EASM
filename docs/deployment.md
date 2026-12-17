# 二进制运行与运维

## 构建与首次启动

运行只需要对应平台的 EASM 程序和可写数据目录。API、调度器及 Worker 在同一进程内运行，默认使用纯 Go SQLite；前端、字典、指纹规则及时区数据已内嵌。默认 DNS 解析器和 Top 1000 端口集合定义在程序中，通过项目策略进行配置。

从源码构建需要 Go 1.25+ 和 Node 22+：

```sh
make build                  # 当前平台：bin/easm
make release                # Linux amd64/arm64、macOS arm64
./bin/easm serve -storage sqlite -data-dir ./data
```

发行程序可以复制到独立目录，重命名为 `easm` 后运行：

```sh
./easm serve -storage sqlite -data-dir ./data
```

访问 <http://127.0.0.1:8080>，首次通过页面创建管理员。`serve` 是默认命令。SQLite 的同一数据目录只能由一个进程持有，不要另外启动 Worker。

构建产物位于忽略版本控制的 `bin/`，按需生成；`make clean` 清理该目录。`web/dist` 是 Go 编译所需的内嵌资源，修改前端后通过 `make web` 更新。

## 启动检查与权限

- **非 root**：输出提示，继续启动。Connect 扫描可由普通用户运行。
- **未检测到 libpcap**：输出提示，继续启动；当前原生扫描引擎不依赖它。
- Linux 检查标准库目录及 `LD_LIBRARY_PATH` 中 libpcap 的 ELF 架构与导出符号；macOS 动态加载并读取版本。检测到库不代表已获得抓包权限。
- 原生 SYN 当前仅支持 Linux IPv4，需要 root 或 `CAP_NET_RAW`。`auto` 在平台、地址族不支持或权限不足时回退 Connect，并记录原因；显式 `syn` 在不可用时报告阶段失败。
- 截图可选安装 Chrome/Chromium，通过 `EASM_CHROME_PATH` 指定路径；缺失时记录不可用，核心扫描继续运行。管理员诊断页及 `/api/system` 展示当前能力。

被动来源、DNS 及目标探测需要网络连通。HTTPS 数据源使用系统信任证书；IPv6 主动探测需宿主机具有可用出口。

## 环境配置

程序读取进程环境变量，**不会自动加载 `.env`**。可参考 `.env.example`，通过 shell 导出或服务管理器传入。

| 名称 | 默认 / 用途 |
| --- | --- |
| `EASM_STORAGE` / `-storage` | 新安装默认 `sqlite`；设置 `DATABASE_URL` 时默认 `postgres`；显式选择优先 |
| `EASM_DATA_DIR` / `-data-dir` | `./data`；建议长期运行使用绝对路径 |
| `EASM_LISTEN` | `serve` 默认 `127.0.0.1:8080`；独立 `server` 默认 `:8080` |
| `EASM_ADMIN_USER` / `EASM_ADMIN_PASSWORD` | 可选初始管理员，默认用户名 admin；密码 12–72 字节，留空时页面设置；不会覆盖已有账号 |
| `EASM_COOKIE_SECURE` | false；HTTPS 反向代理时设 true |
| `EASM_CHROME_PATH` | 可选 Chrome/Chromium 路径，未指定时自动发现 |
| `EASM_WORKERS` | 4，阶段并发槽位，范围 1–16 |
| `EASM_NMAP_PROCESSES` | 4，服务识别子任务额度，范围 1–32；保留兼容名称 |
| `EASM_TLS_PROCESSES` | 8，TLS 子任务额度，范围 1–64 |
| `EASM_SCREENSHOT_PROCESSES` | 1，截图浏览器并发，范围 1–8 |
| `EASM_WEB_DIR` / `EASM_RESOURCES_DIR` | 留空使用内嵌前端/字典；资源目录覆盖仅用于默认字典，DNS/端口在页面配置 |
| `DATABASE_URL` | 仅 PostgreSQL 后端或迁入时需要 |

四项执行资源环境变量仅用于首次 Worker 初始化；之后以「配置 → 执行资源」保存的数据库配置为准。Worker 每 2 秒检查变化，等待当前阶段结束后应用新额度，期间继续心跳，不中断正在运行的任务。各阶段配额与反馈轮共享。

API 与前端须同源；反向代理需保留 Host。需要改变监听地址时，例如：

```sh
EASM_LISTEN=127.0.0.1:9090 ./easm serve -storage sqlite -data-dir /path/to/data
```

长期运行可由 systemd、launchd 等服务管理器管理。退出时发送 SIGTERM 或 Ctrl+C，让 Worker 取消执行、等待网络任务结束并关闭数据库。

## 扫描配置

- 项目策略控制速率、并发、超时、重试、候选上限及原始证据保留天数；项目策略、有效 DNS 解析器和云入口设置保存到批次快照，重试沿用快照。被动来源设置在阶段开始时读取。
- 「配置 → 项目 → 编辑策略」的 TCP 端口范围可选择默认 Top 1000、全部 TCP 或自定义。自定义示例：`80,443,8080-8090,8443`，支持逗号/空白分隔、去重及范围校验；自动模式下使用 Connect。实际端口集合及 SHA-256 写入阶段证据。
- `port_scan_mode=auto` 默认 Top 1000 使用 Connect，全端口优先 SYN。所有项目端口发现合计最多 2000 个并发探测额度；`port_concurrency` 默认 500，范围 1–2000；NetProbe Connect 内部最多 600 并发。`port_rate` 默认 1000/秒，范围 1–10000，独立于并发控制。
- 服务/TLS 并行数同时受项目策略、Worker 子任务额度、阶段预算限制。多个任务的速率会相加，先用代表性样本调参。
- 被动来源使用 Subfinder v2.6.8 注册表；需要密钥的来源记录 `unconfigured`，当前不读取用户主目录的 CLI 密钥配置。来源报错或限流保留原始证据，可排除后重试。
- 「项目 DNS 解析器」支持 IP 和 IP:port，IPv6 端口写作 `[地址]:端口`，最多 32 个。项目留空时继承「配置 → 数据源」中的默认值；全局留空时使用程序默认的 `1.1.1.1`、`8.8.8.8`、`223.5.5.5`。新扫描创建时确定实际解析器，修改默认值不改变已创建批次；旧版本缺少 DNS 快照的批次保留原有回退行为。
- 云入口分类控制共享 IP 的端口、服务识别与域名级 Web/TLS 探测，详见 [云入口规则](cloud-entry.md)。

原生服务识别包含 188 个探针、12,379 条可编译规则，27 条不兼容表达式跳过；每端点最多 12 个探针、8 秒预算。HTTP 固定后端 IP、保留 Host/SNI，不跟随重定向，响应体上限 1 MiB。TLS 支持 1.0–1.3，可采集自签与过期证书，无 OpenSSL 回退或全密码套件枚举。截图为可选能力。

## 数据迁入与备份

SQLite 数据目录包含 `easm.db`、运行期间的 WAL/SHM、目录锁以及 `runs/` 原始证据。不要只复制运行中的数据库文件。证据按批次策略定期清理，结构化历史不会随之删除。

停止 `serve` 后进行离线备份，输出目录必须不存在：

```sh
./easm backup -data-dir ./data -output ./backup-2026-12-14
./easm restore -backup ./backup-2026-12-14 -data-dir ./restored-data
./easm serve -storage sqlite -data-dir ./restored-data
```

备份持有数据目录排他锁，包含一致性 SQLite 快照、原始证据和 `backup.json` SHA-256 清单。恢复校验文件、数据库完整性、外键及 schema 兼容性后才发布新目录；已有目录不会被覆盖。

迁入现有 PostgreSQL：先停止旧 API/Worker，保持数据库和证据目录静止，保留 PostgreSQL 服务以读取快照。源库须具有当前版本表结构，目标目录必须不存在。

```sh
DATABASE_URL='postgres://…' ./easm import-postgres \
  -source-data /path/to/existing-data -data-dir ./imported-data
./easm serve -storage sqlite -data-dir ./imported-data
```

迁入使用只读一致性快照，不迁移或写入源库；保留 ID、账号、审核、扫描历史与 `runs/`。数据和证据全部成功后发布目标目录，`import.json` 记录行数和文件数。

兼容的 PostgreSQL 后端仍可使用 `serve -storage postgres`，或独立 `server` / `worker` 命令。SQLite 使用单写连接与 WAL，四个只读连接提供并发查询；两种后端均支持任务租约、单调代次隔离和检查点恢复。

## 更新与排障

更新流程：停止程序 → 完成备份 → 替换可执行文件 → 使用原数据目录启动。SQLite 自动执行版本迁移；旧程序遇到更高版本数据库会拒绝打开，回退时应使用对应版本的备份。

- `/healthz` 检查数据库连通性；监听失败或目录被其他实例占用会明确报错。
- 没有任务执行：确认使用 `serve`、根域名启用、调度时间及时区正确。
- 部分失败：查看阶段错误和原始 JSONL 证据、DNS 出口及数据源状态；已成功分支仍可查询。
- 扫描慢：区分就绪排队、配额等待、目标探测与入库耗时；累计探测耗时不等于墙钟耗时。
- 前端资源异常：清除不必要的 `EASM_WEB_DIR` 覆盖；修改源码后需重新 `make build`。
- 非 root/libpcap 提示不阻止启动；显式 SYN 的权限失败则按扫描任务错误处理。

验证方式见 [测试与验收](validation.md)，数据及调度语义见 [架构](architecture.md)。
