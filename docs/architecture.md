# 首版架构与数据语义

## 代码布局

```text
cmd/easm               server / worker / migrate 入口
internal/core          策略、范围、地址过滤、字典标准化
internal/store         PostgreSQL 模型、事务、队列、资产事件
internal/scanner       工具适配、解析、固定 DNS 快照、进程组控制
internal/worker        调度、租约心跳、任务执行、文件保留
internal/api           会话、RBAC、项目/资产/扫描/配置 HTTP API
web                    React/Ant Design 控制台
resources              固定字典、许可证、端口、解析器与工具版本清单
```

## 执行图

每个根域名按序执行：

`passive → bruteforce → dns → ports → services → web → tls → dns-feedback → ports-feedback → services-feedback → web-feedback → tls-feedback`

不同根域名可并行，同根域名阶段串行。前一阶段终态失败也允许后续阶段使用已保存的部分证据，批次最终标记 `partial`。SAN 回流最多一轮，范围外名称只保存为候选；回流 DNS 只处理本批次尚未解析的新名称，其后探测当前累计目标。候选达到上限会明确报错，不把截断标记成功。

## 队列和幂等

PostgreSQL 行锁与 `SKIP LOCKED` 领取任务，活跃批次唯一索引阻止项目重叠。任务 `generation` 单调增加，心跳及提交都校验代次和租约；手动重试重置重试预算，但不重置代次。结果写入与任务状态更新在同一事务内；项目级 advisory lock 串行化资产差异计算。

资产唯一键为 `(project_id, kind, key)`。观测唯一键为 `(asset_id, job_id, source)`；相同任务重试只更新该观测。事件包含任务和结果指纹，重复提交不重复生成事件。原始输出路径按代次隔离。

## 发现与关系

每个根域名、每个基础阶段独立建基线。阶段失败的部分结果保存为初始发现，成功补齐后完成基线。新根域名不会将项目已有资产重新计为新增。DNS、服务和 HTTP 信息改变归为变化；新证书指纹在基线后归为变化；已知 IP 与新域名建立关联产生关系变化。

关系表是累计证据图，保留首次/最近观测和最近任务；历史边不因单次缺失被删除。观测记录保留变化前后的时间点。失活当前采用人工审核标记并记录依据，后续观测自动转为重新出现；自动连续缺失判定尚未启用。

## 工具与连接上下文

- 固定版本 subprocess，无用户拼接 shell。超时/取消杀死整个进程组。
- naabu TCP connect 使用字面 IP，Nmap 仅识别已发现端口。
- httpx 使用仅返回已过滤 DNS 快照的本地 UDP resolver、IP allowlist 和 `-pa`。保留域名 URL/Host/SNI，并聚合同一 Web 端点的多个 IP 后端；不跟随重定向。
- tlsx 使用字面 IP:port + 独立域名 SNI，记录证书及绑定。
- 不把 DNS 关联解释为所有权；共享设施按域名上下文探测。

## API

`/api/login` 登录；其余 `/api/*` 需 HttpOnly 会话 cookie。修改请求必须带 `X-EASM-Request: 1`，浏览器 Origin 必须同源。会话摘要存储于数据库，密码 bcrypt；管理员和成员共用内部工作空间，无项目级 ACL。

主要资源：`projects`、`projects/{id}/roots`、`projects/{id}/scans`、`scans/{id}`、`scans/{id}/cancel|retry`、`assets`、`assets/{id}`、`assets/{id}/inactive`、`events`、`dictionaries`、`users`、`source-config`、`system`。`assets` / `events` 支持 `export=csv`；列表分页。详情提供观测、关系和原始输出下载。
