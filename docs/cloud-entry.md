# 云入口与共享设施

入口：**配置 → 云入口与共享设施**（管理员）。仍使用 `/api/cdn-config` 和 `settings.cdn`，现有客户端及历史批次可以继续读取。

## 分类与默认策略

| 后缀 | 分类 | IP 端口发现 | Nmap | 应用访问 |
| --- | --- | --- | --- | --- |
| `volcgslb.com` | 火山 CDN | 跳过 | 跳过 | 业务 Host/SNI |
| `volcgtm.com` | 火山 DNS 调度 | 项目范围 | 探测 | 业务 Host/SNI |
| `sx-img-ipv4.volcgtm.com` | 已知图片 CDN 调度节点（案例启发式） | 跳过 | 跳过 | 业务 Host/SNI |
| `volcenginealb.com` | 火山 ALB | 项目范围 | 跳过 | 业务 Host/SNI |
| `alb.aliyuncsslb.com` | 阿里云 ALB | 项目范围 | 跳过 | 业务 Host/SNI |
| `alb.aliyuncsslbintl.com` | 阿里云国际站 ALB | 项目范围 | 跳过 | 业务 Host/SNI |
| `apigateway-cn-shanghai.volceapi.com` | 火山 API 网关 | 跳过 | 跳过 | 业务 Host/SNI |
| `kunluncan.com` | 阿里云 CDN | 跳过 | 跳过 | 业务 Host/SNI |
| `vedcdnlb.com` | 火山 CDN / 边缘调度（案例启发式） | 跳过 | 跳过 | 业务 Host/SNI |
| `mail.mxhichina.com`、`qiye.aliyun.com` | 阿里邮箱共享服务入口 | 跳过 | 跳过 | 业务 Host/SNI |

这是入口分类，不是源站、IP 所有权或跨租户共享的确认。ALB 和 API 网关不因类型本身标记为共享 IP。通用 DNS 调度后缀也不能单独证明最终 IP 是共享 CDN；同一链路中命中 CDN 规则时才采用对应策略。上海 API 网关规则只匹配指定地域，可为其他地域新增精确后缀。

## 规则字段与优先级

### 多层 CNAME 与末尾点

普通 DNS 阶段对工具返回的所有 CNAME 名称匹配规则，匹配前转小写、去掉 FQDN 末尾的 `.`；同一名称的不同大小写/末尾点表示不会重复生成入口规则证据。任一跳命中的跳过策略会保留，不会被最后一跳的其他后缀覆盖。Web/TLS 始终使用原业务域名，CNAME 目标和最终 IP 不作为自有资产的证明。

- `www.stepfun.com → www.gtm.stepfun.com → *.vedcdnlb.com`：识别火山 CDN / 边缘入口，依据为用户提供链路及 [服务商关联资料](https://www.netify.ai/resources/domains/vedcdnlb.com)，分类为可编辑案例启发式。
- `mail.basemind.com → mail.mxhichina.com → qiye.aliyun.com → … → *.alibabadns.com`：识别阿里邮箱共享入口，依据为 [阿里邮箱官方 CNAME 文档](https://help.aliyun.com/zh/document_detail/446247.html)。不泛化匹配整个 `aliyun.com` 或 `alibabadns.com`，A/CNAME 链也不代替 MX 投递配置检查。
- `finstep.cn → *.volcgslb.com → sx-img-ipv4.volcgtm.com.`：中间 CDN 与末端精确规则均保留，末尾点不影响匹配。

风险阶段另行逐跳查询，保留链路顺序和各跳原生 DNS 证据；普通入口分类使用 DNS 阶段返回的 CNAME 列表，风险阶段的复核结果不会事后改写已调度端口任务的策略。新增默认规则用于新安装；已有部署需在全局配置中添加，新建扫描才使用更新后的配置快照。

### 配置字段

`entry_rules` 每项包含：

- `suffix`：规范化域名后缀；按 DNS 标签边界匹配原始域名和 dnsx 返回的 CNAME 名称，记录实际命中的名称。不按字符串包含判定，因此 `xxxx.com.volcgslb.com` 不属于 `xxxx.com` 的域名范围。
- `type`：`cdn`、`dns_dispatch`、`alb`、`api_gateway`、`shared`。
- `provider`、`source`：服务商与规则依据/文档来源。启发式规则保留其来源，不包装成实际资源所有权证明。
- `port_scan`：`project` 或 `skip`。ALB 的 `project` 遵循项目 Top 1000 / 全 TCP 端口配置，不固定为 80/443。
- `service_scan`：`probe` 或 `skip`，控制通用 Nmap。
- `web_ports`：1–32 个有效 TCP 端口；在 80/443 和实际发现端口之外补充已知监听端口，例如 8001、8443。不代表已确认端口开放。
- `web_paths`：1–10 个以 `/` 开头的路径，始终保留 `/`；不接受完整 URL、查询参数、片段、空白或逗号。用于 httpx 路径探测，不改变 TLS 握手目标。

每个域名保留所有匹配规则及依据；多规则冲突时 `skip` 优先，补充端口/路径取并集。相同根域名输入快照中多个 Host 指向同一 IP 时，底层 IP 扫描采用最严格策略，域名 Web/TLS 证据独立保存。不同根域名的扫描上下文仍隔离；不能把一个根域名的分类传播成另一个根域名的所有权证据。

`cname_suffixes`、`ip_ranges` 和三项开关用于共享设施与工具兜底规则。分类规则自己的跳过策略不受全局开关关闭影响；共享规则或 Naabu CDN 标记也可能进一步限制 Nmap。**纯 ALB 分类、未命中共享规则的 IP** 不传 Naabu `-ec`，避免云厂商 IP 的粗粒度 CDN 判断把监听发现限制为 80/443。

## 应用探测与证据

- 命中分类规则或共享设施规则后，主动应用探测保留业务域名 Host/SNI，不额外生成裸 IP Web 探测。未识别的普通目标使用域名和 IP 探测。
- HTTP 使用当前 DNS 快照固定后端地址；TLS 明确指定 IP 与原业务域名 SNI。ALB CNAME 只作为识别依据，不自动变成新的业务访问域名。
- 已配置为扫描范围、能够进入 DNS 输入的 API 默认服务域名也可以直接分类；仅在 CNAME 链里出现的外部域名不会自动扩大扫描范围。
- Web 非根路径单独保存为 URL 资产，保留 401/403/404 等 HTTP 响应。根路径 404 不等于整个 API 不存在。Web 前端指纹标记为入口响应，不推断后端技术栈。
- DNS、Web 后端、TLS 绑定保存 `cloud_entry`：规则、匹配名称、类型、服务商、来源及策略。IP 端点只保存通用有效策略，不混入其他根域名的 Host 归属。
- 阶段结果 `cloud_entry_decisions` 保存 Host、IP、分类策略和有效 IP 策略（最多 1000 条，有截断标记），可在执行图阶段详情展开。原始 DNS / Web / TLS 观测仍通过已有带 generation/摘要的证据引用下钻。
- IP 探测缓存包含有效策略；Web/TLS 缓存包含域名及分类上下文，避免相同 IP 的不同业务证据混用。补充 Web 路径组合继续受项目候选数限制。

## 配置升级与历史批次

全局配置尚未保存时使用内置默认值。PUT 必须提交 `entry_rules` 数组和三项策略开关；显式保存 `entry_rules: []` 可停用分类规则，重载不会恢复默认值。已保存配置按原值读取，不合并新版默认规则。

批次必须保存完整规则快照，重试始终使用原快照。全局规则修改用于后续新批次；历史结果不会回填成新分类，需要新建扫描批次采集。

## 范围

DNS 悬空与失效绑定检查见 [DNS 与云入口风险检查](dns-entry-risk.md)。CDN 分类不等于可接管；阿里云等平台的域名归属验证仍需独立核实。

本版基于实际 DNS 输出和配置规则分类；不接入云账号 API，也不推断真实后端资源。DNS 调度的完整地域视图、云实例监听配置同步、网关路由清单导入可在此模型上继续扩展。
