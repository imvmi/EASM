# 首版验证记录

验证日期：2026-12-02。宿主 macOS / arm64，PostgreSQL 17.4 容器；生产镜像使用 Go 1.25.0、Node 22.14.0、Debian bookworm。以下区分确定性测试与真实工具验证。

## 已通过

### Go / PostgreSQL

`EASM_TEST_DATABASE_URL=… go test -race -v ./...`、`go vet ./...` 通过。测试数据库使用独立随机 schema。

- 域名标准化、标签边界、IP 策略、IPv6 开关、字典清洗、时区和每周调度。
- 登录、成员权限、CSRF/Origin 校验、根域名导入原子性、数据源配置权限。
- 同项目扫描互斥、并发领取、租约过期恢复、取消/重试后的旧 Worker 隔离。
- 初始基线、失败阶段补齐、重复执行幂等、周期重叠跳过。
- 已有 IP 的新关联产生变化，人工失活后再次观测产生重新出现。
- 固定工具输出契约的两个完整 12 阶段扫描：18 个唯一资产，范围外 SAN 保留候选、私网目标不进入主动探测、第二次扫描没有重复新增。
- 进程超时会终止子进程组；缺失工具明确失败；HTTP 快照解析器不向上游扩展未知名称。

### 真实固定版本工具

`TestRealToolsLocalServices` 在非 root 运行的最终扫描镜像中通过。该测试自行创建本地 DNS、HTTP:8080、TLS:8443 服务与证书，并使用隔离数据库 schema，约 34 秒完成：

1. 被动阶段注入受控种子，不访问第三方被动数据源。
2. shuffledns + massdns 从两条字典中找到 `www.smoke.test`。
3. dnsx 解析；naabu 扫描实际固定 Top 1000 集合并发现服务。
4. Nmap 识别服务，httpx 获取页面，tlsx 采集自签证书。
5. SAN 中的 `cert.smoke.test` 进入回流，`outside.test` 仅保留候选。
6. 服务端断言 HTTP Host 为 `www.smoke.test:8080`、TLS SNI 为 `www.smoke.test`。

联调已修正 tlsx v1.1.9 的 SAN/CN 参数冲突，以及 shuffledns 可信解析器的固定 53 端口约定。扫描 HTTPS 端口时出现错误协议握手日志是受控服务拒绝探测请求的预期现象。

复现：

```sh
docker build -t easm:local .
export EASM_TEST_DATABASE_URL='postgres://easm:easm@host.docker.internal:55432/easm?sslmode=disable'
sh scripts/test-real-tools.sh
```

数据库须从容器可达；Linux 可使用 Docker 网络中的数据库地址。测试创建的服务仅在测试容器内，不需要外部扫描目标。

### 前端与构建

- `npm run build` 通过，Vite 6.4.6。
- `npm audit --audit-level=moderate`：0 vulnerabilities（本次查询结果）。
- 工具镜像和完整 `easm:local` 镜像构建成功。
- `docker compose -p easm-validation up -d --build --wait` 成功，PostgreSQL、API 和 Worker 启动完成，API `/healthz` 正常。
- 浏览器验证登录、发现动态、创建手动项目、字典页和数据源配置保存。控制台只有登录前 `/api/me` 的预期 401，无未捕获页面异常。
- 使用锁定修订的 `nmap-services` 运行 Nmap `--servicedb … --top-ports 1000`，实际 1000 个 TCP 端口与资源列表完全一致。此来源比 Debian Nmap 7.93 自带服务库新：包含 5985/5986，替代旧集合的 3007/3013；运行时服务识别版本与端口数据版本分别固定。

## 当前边界

- 真实工具测试不验证外部被动来源的在线可用性；免费来源成功率、限流、地区网络差异需要实际部署环境观察。
- 未在用户实际 10–50 个根域名上做持续扫描或 32 GB 单机容量测试；当前默认并发是起步参数。
- 失活由人工核查标记；尚未实现基于连续成功覆盖的自动失活。
- CDN/共享设施识别为 CNAME 启发式与工具 IP 分类，不能覆盖所有第三方基础设施。
- massdns 使用并发控制，无严格 QPS 限流；Nmap `--max-rate` 也不等于所有服务探针的全局请求速率。
- 本轮真实工具网络验证为 IPv4；IPv6 策略及过滤有单元测试，实际 IPv6 出口仍需部署验证。
- 前端主包约 1.31 MB（gzip 约 0.41 MB），构建存在 chunk 体积提示，可后续按页面拆包。
- 关系为累计历史证据；当前详情展示最近 500 条关联和 200 条观测，CSV 最多 200,000 行，超出要求缩小筛选。
