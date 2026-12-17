# 测试与验收

## 本机开发检查

```sh
go test -race ./...
go vet ./...
node --test web/src/asset-diff.test.js
git diff --check
```

SQLite 测试无需外部数据库。设置 `EASM_TEST_DATABASE_URL` 后，PostgreSQL 集成测试在独立随机 schema 中执行并自动清理；未设置时这些测试明确跳过：

```sh
EASM_TEST_DATABASE_URL='postgres://easm:password@127.0.0.1:5432/easm?sslmode=disable' go test -race ./...
```

## 发行程序验收

```sh
make build
python3 scripts/release-smoke.py --binary ./bin/easm
# 在对应架构的 Linux 主机验证交叉编译产物：
python3 scripts/release-smoke.py --binary ./bin/easm-linux-amd64
```

脚本直接执行本机程序，使用临时目录、空 PATH 和独立 SQLite 库，验证首页、首次设置、登录、项目/根域名、目录锁、优雅退出、重启会话以及备份恢复。Python 只用于开发验收，不是程序运行依赖。

启动检查的单元测试覆盖 root/非 root 与 libpcap 存在/缺失的组合；两项检查只提示，均不阻止运行。Linux 发行程序继续保持静态构建。

## 原生扫描集成

在具有非回环 IPv4 接口的隔离 Linux 测试主机运行受控测试（8443 端口应空闲，避免其他本机服务影响全端口断言）：

```sh
EASM_NATIVE_ACCEPTANCE=1 go test -v ./internal/scanner -run '^TestNativeStandaloneScanAcceptance$'
EASM_NATIVE_ACCEPTANCE=1 EASM_NATIVE_ACCEPTANCE_ALL=1 go test -v ./internal/scanner -run '^TestNativeStandaloneScanAcceptance$'
go test -v ./internal/probe -run 'TestNativeSYN|TestSYNSource|TestNativeConnect'
```

全流程使用真实本机 DNS/TLS 服务、SQLite 和 Worker，完成 14 阶段；无预置结果/检查点，无引擎 mock。被动第三方来源显式排除以避免外部波动；来源库的状态隔离、错误及取消另有测试。全端口模式覆盖 65,535 端口。

SYN 测试在无权限时确认 unavailable 并跳过原始发包；验证真实开放/关闭端口需 Linux IPv4 和 NET_RAW 权限。源端口仅绑定不监听，避免创建虚假的本机开放端口。自动回退证据由全流程及适配器测试校验。

可选截图测试需要本机 Chrome/Chromium：

```sh
EASM_TEST_SCREENSHOTS=1 go test -race ./internal/scanner -run TestRealBackendScreenshots -v
```

旧命令适配器的回放夹具仍用于协议回归，生产默认使用原生引擎。

## 已验证范围（2026-12-14）

- 包含 PostgreSQL 的全量 race、vet、前端构建及差异测试通过。
- Linux arm64/amd64 普通用户、空 PATH、无额外 capabilities 的全部 14 阶段验收通过；amd64 通过宿主仿真执行。arm64 65,535 端口自动模式及权限失败回退 Connect 通过。
- Linux 有 NET_RAW 时真实 SYN 开放/关闭端口测试通过；无权限行为与 IPv4/IPv6 Connect 通过。
- 两种 Linux 发行程序的初始化、会话重启、排他锁、备份恢复通过；macOS arm64 的原生启动与设置也通过。
- PostgreSQL/SQLite 24 项库存响应对照，覆盖列表、详情、关系及过滤排序；SQLite 专项覆盖 CSV、审核原子性、跨根域名共享资产和 TLS 后端绑定。
- `TestScanFreezesCustomPortsAndResolverInheritance` 对两种后端验证项目 DNS 覆盖、全局继承及创建后的策略隔离；核心解析测试覆盖自定义端口去重、范围、边界、全端口展开和非法输入。原生适配器测试检查实际端口输入、证据和自定义配置的检查点区分。
- SQLite 事务/并发/WAL/外键/取消/独占锁、任务代次恢复、失败提交回滚、检查点复用及过期拥有者拒绝均有测试。
- PostgreSQL 只读迁入保留 ID、账号、历史和证据；备份恢复校验 SHA-256、拒绝覆盖及损坏证据，失败时不发布目标目录。
- 6,000 资产基准在 Apple M5 上概要约 116ms、端口列表约 309ms、关联域名排序约 838ms、Web 列表约 304ms，实际耗时取决于硬件与证据规模。复现命令：`go test ./internal/api -run '^$' -bench BenchmarkLocalInventory6000 -benchtime=1x`。

运行边界和运维命令见 [二进制运行](deployment.md)。
