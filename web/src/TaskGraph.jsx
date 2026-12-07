import React, {useEffect, useMemo, useRef, useState} from 'react'
import {Alert, Button, Collapse, Descriptions, Drawer, Empty, Select, Space, Spin, Table, Tabs, Tag, Typography} from 'antd'
import {MinusOutlined, PlusOutlined, ReloadOutlined} from '@ant-design/icons'
import dayjs from 'dayjs'
import StageTimings from './StageTimings'
import CloudEntryEvidence from './CloudEntryEvidence'
import {layoutStages, stageLabel, stateNames, waitNames} from './task-graph'
import './task-graph.css'

const {Text, Paragraph, Title} = Typography
const time = v => v ? dayjs(v).format('YYYY-MM-DD HH:mm:ss') : '—'
const colors = {running: 'processing', succeeded: 'success', failed: 'error', partial: 'warning'}
const Status = ({value}) => <Tag color={colors[value] || 'default'}>{stateNames[value] || value}</Tag>
const Json = ({value}) => <pre className="json">{JSON.stringify(value, null, 2)}</pre>

// Serial polling avoids out-of-order updates; unmounted/changed requests cannot
// paint a previous selection. Existing data stays visible during refresh.
function useGraphData(request, path, poll = false) {
  const [state, setState] = useState({data: null, error: '', loading: true}), [revision, setRevision] = useState(0)
  useEffect(() => {
    let active = true, timer
    setState({data: null, error: '', loading: true})
    async function load() {
      try {const data = await request(path); if (active) setState({data, error: '', loading: false})}
      catch (e) {if (active) setState(s => ({...s, error: e.message, loading: false}))}
      finally {if (active && poll) timer = setTimeout(load, 5000)}
    }
    load()
    return () => {active = false; clearTimeout(timer)}
  }, [request, path, poll, revision])
  return {...state, reload: () => setRevision(v => v + 1)}
}
const ErrorBox = ({remote}) => remote.error && <Alert type="error" showIcon message={remote.error} action={<Button onClick={remote.reload}>重试</Button>} style={{marginBottom: 12}}/>
const Ref = ({value}) => value && <Paragraph className="graph-ref" copyable={{text: value.id}}><Text type="secondary">证据引用：</Text>{value.id}</Paragraph>

function Artifacts({items}) {
  return <Space wrap>{(items || []).map((item, i) => <Button key={`${item.id}:${i}`} size="small" href={`/api${item.url}`}>{item.tool} · {item.stream}{item.cached ? '（复用副本）' : ''}</Button>)}</Space>
}

function Observation({row, scanID, request}) {
  const remote = useGraphData(request, row.ref.url)
  return <><ErrorBox remote={remote}/><Ref value={row.ref}/><Spin spinning={remote.loading}>{remote.data && <>
    <Descriptions size="small" column={2} items={[
      {key: 'source', label: '来源', children: remote.data.source}, {key: 'generation', label: '阶段代次', children: remote.data.generation},
      {key: 'observed', label: '观测时间', children: time(remote.data.observed_at)}, {key: 'scope', label: '范围', children: `批次 #${scanID} / 根域名 #${remote.data.root_id}`},
    ]}/><Json value={remote.data.data}/>
  </>}</Spin></>
}

function Attempt({scanID, taskID, token, request}) {
  const [page, setPage] = useState(1)
  const remote = useGraphData(request, `/scans/${scanID}/probes/${taskID}/attempts/${token}?page=${page}&size=10`)
  const a = remote.data?.attempt
  return <><ErrorBox remote={remote}/>{a && <>
    <Ref value={{id: `probe_attempt:${taskID}:${token}`}}/>
    <Paragraph>执行阶段 #{a.job_id} · 代次 {a.generation} · 完成于 {time(a.finished_at)} <Status value={a.status}/></Paragraph>
    {a.error && <Alert type="error" message={a.error}/>}
    <Artifacts items={a.artifacts}/>
    <CloudEntryEvidence decisions={a.meta?.cloud_entry_decisions}/>
    <Paragraph type="secondary">以下是本次探测保存的记录；只有阶段提交后才形成资产观测。任务复用与资产归属是不同关系。</Paragraph>
    <Table rowKey="index" size="small" dataSource={remote.data.rows} loading={remote.loading} columns={[
      {title: '序号', dataIndex: 'index', width: 70}, {title: '类型', render: (_, r) => r.record.kind},
      {title: '记录标识', render: (_, r) => <Text style={{wordBreak: 'break-all'}}>{r.record.key}</Text>}, {title: '来源', render: (_, r) => r.record.source},
    ]} expandable={{expandedRowRender: r => <><Ref value={r.ref}/><Paragraph copyable={{text: r.ref.sha256}}>SHA-256: {r.ref.sha256}</Paragraph><Json value={r.record.data}/></>}}
      pagination={{current: page, pageSize: 10, total: Number(a.record_count), showSizeChanger: false, onChange: setPage}}/>
    <Collapse items={[{key: 'meta', label: '本次探测元数据与命令', children: <Json value={a.meta}/>}]}/>
  </>}</>
}

function ProbeDetails({scanID, taskID, request, onStage}) {
  const [view, setView] = useState('attempts'), [page, setPage] = useState(1), [token, setToken] = useState(null)
  const remote = useGraphData(request, `/scans/${scanID}/probes/${taskID}?view=${view}&page=${page}&size=10`, true)
  const task = remote.data?.task, rows = remote.data?.rows || []
  return <><ErrorBox remote={remote}/>{task && <>
    <Space><Title level={5}>{stageLabel(task.kind)} · 探测任务 #{task.id}</Title><Status value={task.status}/></Space>
    <Ref value={{id: `probe_task:${task.id}`}}/>
    <Paragraph type="secondary">{task.scope_root ? `根域名 #${task.scope_root} 上下文隔离` : '同批次共享探测任务'} · 最近执行阶段：#{task.owner_job || '—'} / 代次 {task.owner_generation ?? '—'} · 累计令牌 {task.token}</Paragraph>
    {task.error && <Alert type="error" message={task.error}/>}
    <Tabs activeKey={view} onChange={v => {setView(v); setPage(1); setToken(null)}} items={[{key: 'attempts', label: '已保存执行尝试'}, {key: 'consumers', label: '使用此任务的阶段'}]}/>
    <Table size="small" rowKey={view === 'attempts' ? 'token' : 'id'} dataSource={rows} loading={remote.loading} columns={view === 'attempts' ? [
      {title: '尝试令牌', dataIndex: 'token', render: v => <Button type="link" onClick={() => setToken(v)}>#{v}</Button>},
      {title: '执行阶段', render: (_, r) => `${r.root} · ${stageLabel(r.stage)} (#${r.job_id})`}, {title: '状态', dataIndex: 'status', render: v => <Status value={v}/>},
      {title: '完成时间', dataIndex: 'finished_at', render: time},
    ] : [
      {title: '根域名', dataIndex: 'root'}, {title: '阶段', render: (_, r) => <Button type="link" onClick={() => onStage(r.id)}>{stageLabel(r.stage)} #{r.id}</Button>},
      {title: '当前状态', dataIndex: 'status', render: v => <Status value={v}/>},
    ]} pagination={{current: page, pageSize: 10, total: Number(rows[0]?.total || 0), showSizeChanger: false, onChange: setPage}}/>
    <Paragraph type="secondary">使用关系记录该阶段访问过任务，并不单独证明发生缓存命中；命令中的复用标记可确认复用。运行中或进程中断且未完成保存的尝试可能没有完成记录。</Paragraph>
    {token !== null && <Attempt key={`${taskID}:${token}`} scanID={scanID} taskID={taskID} token={token} request={request}/>}
  </>}</>
}

function StageEvidence({scanID, jobID, request, onStage}) {
  const [view, setView] = useState('observations'), [page, setPage] = useState(1), [taskID, setTaskID] = useState(null)
  const remote = useGraphData(request, `/scans/${scanID}/jobs/${jobID}/evidence?view=${view}&page=${page}&size=10`, true)
  const job = remote.data?.job, rows = remote.data?.rows || []
  return <><ErrorBox remote={remote}/>{job && <>
    <Space wrap><Title level={5}>{job.root} · {stageLabel(job.stage)}</Title><Status value={job.status}/><Tag>阶段 #{job.id}</Tag></Space>
    <Descriptions size="small" column={2} items={[
      {key: 'generation', label: '当前代次', children: job.generation}, {key: 'attempts', label: '本轮尝试', children: job.attempts},
      {key: 'worker', label: 'Worker', children: job.worker || '—'}, {key: 'started', label: '开始', children: time(job.started_at)},
      {key: 'finished', label: '完成', children: time(job.finished_at)}, {key: 'result', label: '结果所属代次', children: job.result?.generation ?? '历史结果未记录'},
    ]}/>
    {job.error && <Alert type="error" showIcon message={job.error} style={{marginBottom: 12}}/>}
    <StageTimings result={job.result}/><Artifacts items={job.artifacts}/>
    {!!job.result?.cloud_entry_decisions?.length && <Collapse style={{marginTop:12}} items={[{key:'cloud-entry',label:'云入口识别与探测决策',children:<><CloudEntryEvidence decisions={job.result.cloud_entry_decisions}/>{job.result.cloud_entry_decisions_truncated&&<Text type="secondary">仅展示前 1000 条，完整依据见 DNS 观测及规则快照。</Text>}</>}]}/>}
    <Tabs activeKey={view} onChange={v => {setView(v); setPage(1); setTaskID(null)}} items={[{key: 'observations', label: '已提交资产观测'}, {key: 'probes', label: '实际探测子任务'}]}/>
    <Table size="small" rowKey="id" dataSource={rows} loading={remote.loading} columns={view === 'observations' ? [
      {title: '类型', dataIndex: 'kind', width: 90}, {title: '资产标识', dataIndex: 'key', render: v => <Text style={{wordBreak: 'break-all'}}>{v}</Text>},
      {title: '来源', dataIndex: 'source'}, {title: '代次', render: (_, r) => <Tag color={r.current_generation ? 'blue' : 'default'}>{r.generation}{r.current_generation ? ' · 当前' : ' · 历史留存'}</Tag>},
      {title: '观测时间', dataIndex: 'observed_at', render: time},
    ] : [
      {title: '子任务', render: (_, r) => <Button type="link" onClick={() => setTaskID(r.id)}>{stageLabel(r.kind)} #{r.id}</Button>},
      {title: '状态', dataIndex: 'status', render: v => <Status value={v}/>}, {title: '使用阶段数', dataIndex: 'consumer_count'},
      {title: '执行归属阶段', dataIndex: 'owner_job', render: v => `#${v || '—'}`},
    ]} expandable={view === 'observations' ? {expandedRowRender: r => <Observation key={r.ref.id} row={r} scanID={scanID} request={request}/>} : undefined}
      pagination={{current: page, pageSize: 10, total: Number(rows[0]?.total || 0), showSizeChanger: false, onChange: setPage}}/>
    {view === 'observations' && <Paragraph type="secondary">展开记录可读取对应根域名、阶段代次的证据。历史留存不是当前尝试的新发现。相同观测被重试更新后，旧引用会报告已变化。</Paragraph>}
    <Collapse items={[{key: 'result', label: '阶段结果、跳过原因与策略元数据', children: <Json value={job.result}/>}]}/>
    {taskID && <section className="graph-probe-details"><ProbeDetails key={taskID} scanID={scanID} taskID={taskID} request={request} onStage={onStage}/></section>}
  </>}</>
}

export default function TaskGraph({scanID, request, active = true, onSnapshot}) {
  const remote = useGraphData(request, `/scans/${scanID}/graph`, active)
  const [rootID, setRootID] = useState(null), [selected, setSelected] = useState(null), [zoom, setZoom] = useState(1)
  const viewport = useRef(null), drag = useRef(null)
  const nodes = remote.data?.nodes || [], roots = nodes.filter(n => n.type === 'root'), stages = nodes.filter(n => n.type === 'stage')
  const effectiveRoot = roots.some(r => r.data.id === rootID) ? rootID : roots[0]?.data.id
  const visible = stages.filter(n => n.data.root_id === effectiveRoot)
  const topology = JSON.stringify([visible.map(n => [n.id, n.data.id, n.data.position]), (remote.data?.edges || []).filter(e => e.type === 'depends_on').map(e => [e.id,e.source,e.target])])
  const layout = useMemo(() => layoutStages(visible, remote.data?.edges || []), [topology])
  const live = new Map(visible.map(n => [n.id, n.data]))
  const scan = nodes.find(n => n.type === 'scan')?.data
  useEffect(() => {if (scan) onSnapshot?.(scan)}, [scan, onSnapshot])
  function chooseRoot(id) {setRootID(id); setSelected(null); if (viewport.current) {viewport.current.scrollLeft = 0; viewport.current.scrollTop = 0}}
  function chooseStage(id) {const stage = stages.find(n => n.data.id === id); if (stage) {setRootID(stage.data.root_id); setSelected(id)}}
  return <>
    <div className="graph-toolbar"><Space wrap>
      <Select aria-label="执行图根域名" showSearch optionFilterProp="label" style={{minWidth: 260}} value={effectiveRoot} onChange={chooseRoot} options={roots.map(r => {
        const jobs = stages.filter(n => n.data.root_id === r.data.id), done = jobs.filter(n => n.data.status === 'succeeded').length
        return {value: r.data.id, label: `${r.data.name} · ${done}/${jobs.length} 成功`}
      })}/>
      <Button icon={<MinusOutlined/>} aria-label="缩小执行图" onClick={() => setZoom(v => Math.max(.25, v - .1))}/><Text>{Math.round(zoom * 100)}%</Text><Button icon={<PlusOutlined/>} aria-label="放大执行图" onClick={() => setZoom(v => Math.min(1.5, v + .1))}/>
      <Button onClick={() => {if (viewport.current && layout.width) {setZoom(Math.max(.25, Math.min(1, (viewport.current.clientWidth - 16) / layout.width))); viewport.current.scrollTo({left: 0, top: 0})}}}>适应宽度</Button>
      <Button onClick={() => {setZoom(1); if (viewport.current) viewport.current.scrollTo({left: 0, top: 0})}}>重置视图</Button>
      <Button icon={<ReloadOutlined/>} onClick={remote.reload}>刷新</Button>
    </Space><Text type="secondary">每 5 秒刷新 · {time(remote.data?.generated_at)}</Text></div>
    <ErrorBox remote={remote}/>
    <Paragraph type="secondary">实线箭头从前置阶段指向依赖阶段。端口阶段可提前执行服务 / Web / TLS 子任务，后续阶段可能复用结果；点击节点查看实际探测与证据。拖动画布空白区域平移。</Paragraph>
    <Space wrap className="graph-legend">{['pending','running','succeeded','failed','cancelled'].map(status => <Status key={status} value={status}/>)}</Space>
    <Spin spinning={remote.loading}>
      {layout.error ? <Alert type="error" message={layout.error}/> : !visible.length && !remote.loading ? <Empty description="此批次没有阶段任务"/> :
        <div className="task-graph-viewport" ref={viewport} onPointerDown={e => {
          if (e.button !== 0 || e.target.closest('button')) return
          drag.current = {x: e.clientX, y: e.clientY, left: e.currentTarget.scrollLeft, top: e.currentTarget.scrollTop}; e.currentTarget.setPointerCapture(e.pointerId)
        }} onPointerMove={e => {if (drag.current) {e.currentTarget.scrollLeft = drag.current.left - (e.clientX - drag.current.x); e.currentTarget.scrollTop = drag.current.top - (e.clientY - drag.current.y)}}} onPointerUp={() => {drag.current = null}} onPointerCancel={() => {drag.current = null}}>
          <div style={{width: layout.width * zoom, height: layout.height * zoom, position: 'relative'}}>
            <div className="task-graph-canvas" style={{width: layout.width, height: layout.height, transform: `scale(${zoom})`}}>
              <svg width={layout.width} height={layout.height} aria-hidden="true"><defs><marker id={`graph-arrow-${scanID}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#94a3b8"/></marker></defs>
                {layout.edges.map(e => <path key={e.id} d={e.path} fill="none" stroke="#94a3b8" strokeWidth="1.5" markerEnd={`url(#graph-arrow-${scanID})`}/>)}</svg>
              {layout.nodes.map(n => {const j = live.get(n.id);return <button key={n.id} className={`task-graph-node status-${j.status} ${selected === j.id ? 'selected' : ''}`} style={{left: n.x, top: n.y, width: n.width, height: n.height}} onClick={() => setSelected(j.id)} aria-label={`${stageLabel(j.stage)} · ${stateNames[j.status]} · 查看证据`}>
                <span className="graph-node-title">{stageLabel(j.stage)}</span><span className="graph-node-state">{stateNames[j.status]}{j.lease_expired ? ' · 租约待恢复' : ''}</span>
                <span className="graph-node-meta">{j.wait_reason ? waitNames[j.wait_reason] : `观测 ${j.current_observation_count} · 子任务 ${j.probe_count}`}</span>
                <span className="graph-node-meta">#{j.id} · 代次 {j.generation} · 尝试 {j.attempts}</span>
              </button>})}
            </div>
          </div>
        </div>}
    </Spin>
    <Collapse style={{marginTop: 16}} items={[{key: 'roots', label: `根域名概览（${roots.length}）`, children: <div className="graph-root-grid">{roots.map(r => {
      const jobs = stages.filter(n => n.data.root_id === r.data.id), counts = {}
      for (const n of jobs) counts[n.data.status] = (counts[n.data.status] || 0) + 1
      return <button key={r.id} className={`graph-root-card ${r.data.id === effectiveRoot ? 'selected' : ''}`} onClick={() => chooseRoot(r.data.id)}><strong>{r.data.name}</strong><span>{Object.entries(counts).map(([k,v]) => `${stateNames[k] || k} ${v}`).join(' · ')}</span></button>
    })}</div>}, {key: 'contract', label: '图与证据说明', children: <Paragraph>节点分为批次、根域名、阶段、探测任务、执行尝试、探测记录、资产观测、资产和原始文件。依赖边表达调度顺序，使用边表达阶段访问共享任务，观测边表达具体证据对应资产。观测引用包含代次与内容 SHA-256；原始文件按执行代次定位，超过保留期会提示不可用。页面展示当前状态与已保存证据，已保存尝试可下钻查看。</Paragraph>}]}/>
    <Drawer width={940} open={selected !== null} title="阶段执行与证据" onClose={() => setSelected(null)} destroyOnClose>
      {selected !== null && <StageEvidence key={`${scanID}:${selected}`} scanID={scanID} jobID={selected} request={request} onStage={chooseStage}/>}
    </Drawer>
  </>
}
