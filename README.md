# EASM · 外部资产发现

面向内部小团队的首版资产发现平台：从项目根域名开始，持续发现域名、DNS、IP、TCP 服务、Web 端点和证书，并按日期展示初始发现、新增、变化与重新出现。

Go API + SQLite / PostgreSQL 持久化队列 + Worker + React/Ant Design 控制台。`easm serve` 在一个进程中运行 API 和 Worker，新安装默认使用纯 Go SQLite。前端、默认资源及核心扫描引擎均已内置，运行只需要一个程序和一个数据目录；截图可选安装 Chrome。详见 [二进制运行与运维](docs/deployment.md)。

两种存储后端均支持小任务检查点恢复、按 IP 分批的端口/丰富探测流水线，以及同批次跨根域名的端口和服务探测复用。Web Host/TLS SNI 保持独立，扫描详情可查看持久化探测进度与原始证据。

控制台提供统一「资产」工作区：默认聚合全部根域名并按项目内资产去重，可切换单根域名证据视角。支持未关联资产查询、分类专用筛选、全量导出、失活标记、单条/批量归属确认与审计历史、Web 后端截图、DNS/TLS 配置、关系树及字段级变化对照。详见 [统一资产工作区](docs/asset-relations.md)。

人工发现的漏扫域名可通过资产页右上角「导入已知域名」批量补充，预览范围匹配结果后可立即检测；后续周期扫描持续带入启用种子。在「配置 → 项目 → 管理根域名 → 已知域名」维护备注和启用状态。详见 [已知域名导入与定向检测](docs/known-domains.md)。

## 快速启动

单程序启动控制台和 Worker，无需 PostgreSQL：

```sh
./easm serve -data-dir ./data
```

访问 <http://127.0.0.1:8080>，首次通过页面设置管理员。无需安装数据库、Go、Node 或扫描命令；被动来源及目标探测需要网络连通。若已配置 `DATABASE_URL`，默认继续使用 PostgreSQL；可用 `-storage sqlite` 显式覆盖。迁入、备份与恢复命令见 [二进制运维](docs/deployment.md#数据迁入与备份)。

启动前检查权限及 libpcap：非 root 或未检测到 libpcap 均只提示、继续启动。原生扫描不依赖 libpcap；Linux IPv4 SYN 需要 root 或 `CAP_NET_RAW`，自动模式在权限不足时回退 Connect。

### 使用流程

1. 在「配置 → 项目」创建项目，选择每日 / 每周一 / 手动、时区、字典和端口范围。
2. 导入根域名，每行一个；系统标准化、去重，可按根域名停用后续扫描。
3. 点击「立即扫描」，在「任务」查看阶段、错误、参数与原始输出；支持取消与重试。
4. 首次结果在「动态 → 初始发现」查看；后续新增默认显示在「新增」。按项目、日期、时区、批次和资产类型筛选并导出 CSV。
5. 在「资产」查看全部或单根域名的最新信息、来源、历史与关系。人工核查后可填写依据标记失活；再次观测产生“重新出现”。

「配置」默认打开「项目」选项卡，成员可管理项目与扫描。管理员还可使用执行资源、CDN 与共享设施、字典管理、团队成员、数据源与调度诊断选项卡；成员不能管理账号/全局配置或启用私网探测。

「执行资源」可设置每个 Worker 的阶段并发、服务识别/TLS 子任务额度和截图浏览器并发。保存后 Worker 自动等待当前阶段完成、切换额度并恢复领取任务，无需重启；页面显示各 Worker 的实际额度与应用状态。首次 Worker 启动导入环境变量，之后以数据库配置为准，重启仍保留。项目级并行数和速率预算仍在「项目 → 编辑策略」中设置。

「CDN 与共享设施」可维护 CNAME 后缀和 IPv4/IPv6 CIDR 规则，分别控制共享 IP 端口扫描、CDN/WAF 80/443 限制和服务识别。默认跳过已识别共享 IP 的端口扫描、将受限共享目标限定为 80/443，并跳过 CDN/共享端点的服务识别；Web/TLS 探测继续保留。保存后用于新扫描批次，配置快照可在「任务 → 详情 → 策略快照」查看，重试沿用原快照。

「任务 → 批次详情 → 执行图」按根域名展示实际阶段依赖、执行状态和等待原因，点击节点可下钻到共享探测子任务、执行尝试、已提交资产观测和指定代次原始输出。观测引用包含代次与内容摘要，防止重试覆盖后误读旧证据。节点/关系类型、接口与证据保留语义见 [任务执行图与证据引用](docs/task-graph.md)。

「配置 → 云入口与共享设施」进一步区分 CDN、DNS 调度、ALB 和 API 网关，支持独立端口/服务识别策略、补充 Web/TLS 端口和 Web 路径。内置火山 CDN/ALB/API 网关与阿里云 ALB 规则；识别依据与有效策略可在资产详情和任务证据中查看。迁移、优先级及历史快照语义见 [云入口与共享设施](docs/cloud-entry.md)。

## 首版能力

| 环节 | 实现 |
| --- | --- |
| 被动 / 主动发现 | 内嵌 Subfinder 来源库；原生 DNS 字典枚举、逐级三样本泛解析过滤 |
| DNS / 端口 | 原生 DNS（含 TCP 重试）；NetProbe Connect / Linux 原生 IPv4 SYN；端口发现共享 2000 探测并发 |
| 服务 / Web / TLS | NetProbe 内嵌服务规则；Go HTTP + Wappalyzer 指纹；Go TLS 证书、SAN 与单轮回流 |
| 任务可靠性 | 数据库队列、租约、心跳、过期恢复、单调代次隔离、重试、取消 |
| 扫描效率 | 显式阶段依赖图、服务/TLS 有限并行、Worker 任务上限、证书回流增量去重 |
| 资产变化 | 项目级去重、阶段基线、观测历史、关系变化、证书续签/服务变化 |
| 范围控制 | 标签边界匹配，范围外证书名称仅存候选，地址过滤，固定 DNS 快照的 HTTP Host/SNI 探测 |

默认字典来自 DictionaryHouse/Subdomain_List，原始 11,779 条，单标签清洗后 11,776 条。`resources/` 保留字典、许可证与来源校验清单；DNS 和 Top 1000 端口默认值定义在 `internal/core/scan_defaults.go`。项目策略支持自定义 DNS 解析器和 TCP 端口列表/范围，扫描创建时保存策略快照。首版不包含 UDP、爬取和漏洞检测。

Web 截图可在项目扫描策略中启用（默认关闭）。可通过 `EASM_CHROME_PATH` 指定 Chrome/Chromium。缺少浏览器时记录截图不可用，核心扫描继续运行；管理员诊断页显示当前进程的能力。每个 Worker 默认最多运行一个截图浏览器，可在「配置 → 执行资源」调整为 1–8。

## 开发与测试

构建需要 Go 1.25+、Node 22+；PostgreSQL 17 仅用于兼容后端及其集成测试。`make build` 构建纯 Go 单程序并嵌入前端；`make release` 生成 Linux amd64/arm64 和 macOS arm64 程序。仓库中的 `web/dist` 是已构建资源，修改前端后需重新运行 `make web`。

发行产物按需生成到 `bin/`，使用 `make clean` 清理。可通过 `python3 scripts/release-smoke.py --binary ./bin/easm` 验证本机二进制生命周期。

```sh
make web
export EASM_ADMIN_PASSWORD='your-local-password'
make run
# make run 已包含 Worker；SQLite 数据目录不允许另开 Worker 进程。
```

测试使用随机独立数据库 schema，结束后自动清理：

```sh
export EASM_TEST_DATABASE_URL='postgres://easm:easm@127.0.0.1:55432/easm?sslmode=disable'
go test -race -v ./...
go vet ./...
node --test web/src/asset-diff.test.js
# 本机有 Chrome/Chromium 和私网接口时验证真实 HTTP/HTTPS 后端截图
EASM_TEST_SCREENSHOTS=1 go test -race ./internal/scanner -run TestRealBackendScreenshots -v
```

未设置测试数据库时，PostgreSQL 集成测试会明确跳过。原生全流程验收见 [测试与验收](docs/validation.md)。

## 文档

- [DNS 与云入口风险检查](docs/dns-entry-risk.md)：悬空 CNAME、失效绑定、逐跳证据、独立并发及风险处置。

- [部署与运维](docs/deployment.md)
- [架构与实现约定](docs/architecture.md)
- [验证记录及当前边界](docs/validation.md)
