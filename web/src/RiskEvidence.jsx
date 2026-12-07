import React, {useEffect, useState} from 'react'
import {Alert, Button, Collapse, Descriptions, Input, Select, Space, Table, Tag, Typography} from 'antd'

export const riskTypes = {dangling_cname: '疑似悬空 CNAME', unbound_service: '疑似失效绑定'}
export const riskStates = {open: '异常持续存在', clear: '已观测恢复', inconclusive: '本次复核不确定'}
export const reviewStates = {pending: '待核查', confirmed: '已确认异常', false_positive: '误报', fixed: '已修复'}
const date = value => value ? new Date(value).toLocaleString() : '—'

export function RiskReview({asset, request, onSaved}) {
  const [data, setData] = useState(null), [status, setStatus] = useState('pending'), [note, setNote] = useState(''), [error, setError] = useState(''), [busy, setBusy] = useState(false)
  const apply = value => {setData(value);setStatus(value.review?.[0]?.status || 'pending');setNote(value.review?.[0]?.note || '')}
  useEffect(() => {let active = true;request(`/assets/${asset.id}/risk-review`).then(v => {if(active) apply(v)}).catch(e => {if(active) setError(e.message)});return () => {active=false}}, [asset.id, request])
  async function save() {setBusy(true);setError('');try{apply(await request(`/assets/${asset.id}/risk-review`, 'PUT', {status,note}));onSaved?.()}catch(e){setError(e.message)}finally{setBusy(false)}}
  return <Space direction="vertical" style={{width:'100%'}}><Alert type="info" message="人工处置与自动观测分别保存" description="已确认异常表示已核实悬空解析或失效绑定，不等于确认可被接管。填写核查依据；后续扫描不会覆盖人工处置记录。"/>{error && <Alert type="error" message={error}/>}<Select aria-label="风险处置状态" value={status} onChange={setStatus} options={Object.entries(reviewStates).map(([value,label])=>({value,label}))}/><Input.TextArea aria-label="风险核查依据" rows={3} maxLength={1000} value={note} onChange={e=>setNote(e.target.value)} placeholder="核查依据、修复记录或误报原因"/><Button type="primary" disabled={!data || note.trim().length<3} loading={busy} onClick={save}>保存风险处置</Button><Typography.Text type="secondary">最近 50 条处置记录</Typography.Text><Table rowKey="id" size="small" dataSource={data?.history || []} columns={[{title:'时间',dataIndex:'updated_at',render:date},{title:'操作人',dataIndex:'username'},{title:'处置',dataIndex:'status',render:v=>reviewStates[v]},{title:'依据',dataIndex:'note'}]}/></Space>
}

export default function RiskEvidence({data}) {
  const evidence = data.evidence || {}
  return <><Alert type={data.status==='open'?'warning':'info'} showIcon message={riskTypes[data.risk_type] || data.risk_type} description="接管可行性：未确认。检测使用只读 DNS / HTTP / TLS 证据；资源重新申领和域名归属验证条件需要另外核实。"/>
    <Descriptions title="风险观测" column={2} items={[
      {key:'host',label:'业务域名',children:data.host},{key:'status',label:'自动复核',children:riskStates[data.status]},
      {key:'severity',label:'严重程度 / 置信度',children:`${{medium:'中',unknown:'未定'}[data.severity] || data.severity} / ${{medium:'中',low:'低'}[data.confidence] || data.confidence}`},
      {key:'rule',label:'规则 / 版本',children:`${data.rule_id || '未命中'} / ${data.rule_version}`},
      {key:'first',label:'首次异常',children:date(data.first_detected)},{key:'confirmed',label:'最近确认异常',children:date(data.last_confirmed)},
      {key:'check',label:'最近复核',children:date(data.checked_at)},{key:'clear',label:'观测恢复',children:date(data.recovered_at)},
    ]}/>
    <Collapse items={(evidence.dns || []).map((trace,i)=>({key:String(i),label:<Space><Tag>{trace.resolver}</Tag><span>{trace.state} · {trace.terminal}</span></Space>,children:<><Typography.Paragraph>CNAME 链：{[data.host,...(trace.chain || [])].join(' → ')}</Typography.Paragraph><Table rowKey={(_,j)=>j} size="small" pagination={false} dataSource={trace.queries || []} columns={[{title:'查询时间',dataIndex:'at',render:date},{title:'名称',dataIndex:'name'},{title:'类型',dataIndex:'type'},{title:'响应码',render:(_,q)=>q.error || q.rcode},{title:'回答 / TTL',render:(_,q)=>(q.answers || []).map((a,j)=><div key={j}>{a.type} {a.value} · {a.ttl}s</div>)},{title:'负缓存 TTL',dataIndex:'negative_ttl'}]} scroll={{x:'max-content'}}/></>}))}/>
    <Table style={{marginTop:16}} rowKey={(_,i)=>i} size="small" dataSource={evidence.http || []} columns={[{title:'业务 URL / Host / SNI',dataIndex:'url'},{title:'连接 IP',dataIndex:'ip'},{title:'HTTP',dataIndex:'status'},{title:'证据',render:(_,h)=>h.error || h.body_excerpt || '未命中特定失效指纹'}]} expandable={{expandedRowRender:h=><pre style={{whiteSpace:'pre-wrap'}}>{JSON.stringify(h,null,2)}</pre>}} scroll={{x:'max-content'}}/>
  </>
}
