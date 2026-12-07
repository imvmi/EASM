# 任务执行图与证据引用

入口：**任务 → 批次详情 → 执行图**。管理员与成员沿用现有任务读取权限，所有接口都要求登录。

## 页面与调度语义

- 以批次为范围，按根域名选择阶段图；根域名概览可快速定位失败或运行中的分组。节点支持键盘选择，画布支持缩放、滚动与拖动空白区域平移。
- 图使用稳定节点 ID，布局只依赖拓扑和持久化阶段位置。每 5 秒串行刷新，刷新不重排节点、不重置缩放和选择；切换批次清理旧请求结果。
- 读取批次落库的 `job_dependencies`，不使用今天的默认模板替换已保存的依赖。调度、重试和图展示使用同一份依赖图。
- `pending` 可细分为等待前置阶段、等待重试时间、等待调度 / 资源准入；按当前调度器语义推导。失败的前置阶段不一定阻止后续阶段，v2 的 cancelled 前置阶段会阻止领取。运行中租约过期显示“租约待恢复”。“等待调度 / 资源准入”不推断具体工具额度已满。
- 阶段图反映领取与结果提交顺序。端口流水线可以提前执行服务、Web、TLS 子任务，必须下钻“实际探测子任务”查看实际执行；共享任务的使用关系不单独证明缓存命中。复用标记来自已保存命令的 `cached` 字段。
- 阶段观测数分为全部留存与当前 generation；节点显示当前 generation 的观测数，详情明确区分历史留存。结果耗时来自最近已保存结果，其 generation 可能早于当前正在执行的 generation。
- 子任务范围为 `scope_root=0` 时可在同批次共享；Web/TLS 等任务保留根域名上下文。图不会因为任务共享而向另一个根域名添加资产观测。

## 接口

图及下钻集合返回 `schema_version: "easm.task-graph.v1"`。路径均以 `/api` 为前缀。

| 路径 | 用途 |
| --- | --- |
| `/scans/{scan}/graph` | 批次、根域名、阶段节点及包含/依赖边；通过只读 repeatable-read 事务读取一致快照 |
| `/scans/{scan}/jobs/{job}/evidence?view=observations\|probes&page=1&size=10` | 指定阶段的观测或探测子任务，附带对应关系边 |
| `/scans/{scan}/probes/{task}?view=attempts\|consumers&page=1&size=10` | 已保存尝试或使用该任务的阶段 |
| `/scans/{scan}/probes/{task}/attempts/{token}?page=1&size=10` | 单次尝试的记录分页、内容摘要及原始输出引用 |
| `/scans/{scan}/observations/{observation}?generation=…&sha256=…` | 校验并读取特定观测证据引用 |
| `/scans/{scan}/jobs/{job}/artifacts/{generation}/{file}` | 根据保存的命令清单下载指定代次原始输出 |

下钻接口校验批次与阶段、子任务、尝试的归属，不接受用另一个批次 ID 读取同一资源。观测同时校验根域名及资产项目归属。列表大小沿用 API 的分页上限，界面每页 10 条，不把全部子任务及证据一次加载进画布。

## 节点规范

图节点格式：`{id, type, data}`。下钻列表通过 `ref` 暴露相同的类型与稳定标识，`ref.url` 是可在 `/api` 下解析的读取地址。

| type | ID | 含义 |
| --- | --- | --- |
| `scan` | `scan:{id}` | 批次、项目与策略快照 |
| `root` | `root:{id}` | 根域名分组 |
| `stage` | `stage:{job_id}` | 阶段任务，当前状态可更新 |
| `probe_task` | `probe_task:{id}` | 按策略/输入哈希去重的探测任务，状态可更新 |
| `probe_attempt` | `probe_attempt:{task_id}:{token}` | 已完成保存的执行尝试；token 区分重试 |
| `probe_record` | `probe_record:{task_id}:{token}:{index}` | 尝试结果 records 数组的 1-based 记录，附 SHA-256 |
| `observation` | `observation:{id}:{generation}:{sha256}` | 指定代次与内容的观测引用 |
| `asset` | `asset:{id}` | 项目内共享资产实体；其当前属性不等同于历史观测 |
| `artifact` | `artifact:{job_id}:{generation}:{file}` | 指定执行目录中的 stdout/stderr 文件 |

`stage` 和 `probe_task` ID 表示生命周期实体，不承诺状态不可变；保存的 `probe_attempt` 和 `probe_record` 用 token 固定执行版本。不能把任务 ID 当作一次尝试的证据 ID。

## 关系规范

边格式：`{id, type, source, target}`，ID 由关系类型及两个端点组成。

| type | source → target | 语义 |
| --- | --- | --- |
| `contains` | scan → root；root → stage | 批次内包含 |
| `depends_on` | 前置 stage → 后续 stage | 统一按执行流方向画箭头；target 依赖 source |
| `consumes` | stage → probe_task | 阶段访问过该探测任务，包括执行、等待或使用已有结果 |
| `has_attempt` | probe_task → probe_attempt | 已保存尝试 |
| `executes` | stage → probe_attempt | 实际负责这次尝试的阶段，generation 在尝试数据中 |
| `produced` | stage → observation；probe_attempt → probe_record | 已提交观测或已保存探测记录 |
| `observes` | observation → asset | 证据指向项目内资产实体 |
| `raw_output` | stage / probe_attempt → artifact | 已保存命令引用的原始输出 |

仅第一层的 contains/depends_on 进入默认阶段画布，其余随下钻接口返回。没有建立探测记录到观测的逐条映射时，不以相同 key 猜测一条 produced 边。已有资产关系图仍表达资产关联；执行图关系不代表所有权、风险结论或验证成功。

## 证据验证与保留

观测是 `asset_id + job_id + source` 上的 upsert 投影，重试可以覆盖 data、generation、observed_at，因此 **观测数据库 ID 本身不是不可变历史证据**。

观测引用包含 scan/job/root/asset ID、generation 和 SHA-256。摘要使用 Go `encoding/json` 编码以下字段的对象（字符串键排序，无额外空白，时间转换为 UTC 后按 Go time.Time 的 RFC3339 表示），然后执行 SHA-256：

```text
id, asset_id, job_id, root_id, generation, source, observed_at, data
```

引用读取端重新计算并比较 generation 与摘要。一致返回证据数据；已变化返回 `409`，提示旧版本没有归档；不存在或不属于该批次返回 `404`。探测记录摘要同样基于返回的 record 对象编码。摘要用于验证引用是否仍匹配保存内容，不是数字签名。

原始输出仅允许读取该批次已保存阶段结果或探测尝试命令清单中的 stdout/stderr，路径使用明确的 job_id/generation，避免把“当前代次文件”误当成过去尝试的输出。使用受限文件根目录访问，防止路径/符号链接越界；已引用文件被保留策略清理后返回 `410`。未被保存清单引用的文件返回 `404`。文件引用本身不附内容签名。

当前阶段结果可能在重试时被替换；存在已保存 probe_attempt 的输出仍可通过尝试读取。没有尝试归档支撑的旧阶段输出引用可能失去可解析清单。旧版阶段结果若没有 generation，不生成猜测的文件链接。

## 后续扩展边界

本版提供当前执行图、已保存探测尝试和证据下钻。阶段状态尚无完整事件日志，进程中断未保存的探测尝试也可能缺失；不能据此宣称完整时间线回放。下一步可补阶段尝试/事件存储，再引入 analysis、claim、validation 与 supports/refutes/supersedes 等结论关系。现有 schema_version 为此保留演进空间，当前不生成没有证据支撑的分析结论。
