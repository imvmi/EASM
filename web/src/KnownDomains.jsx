import React, {useEffect, useRef, useState} from 'react'
import {Alert, Button, Checkbox, Drawer, Input, Modal, Select, Space, Switch, Table, Tag, Typography, Upload} from 'antd'
import {UploadOutlined} from '@ant-design/icons'
import dayjs from 'dayjs'

const {Text, Paragraph} = Typography
const labels = {new:'新增种子',existing:'已有种子',reenable:'重新启用',duplicate:'本次重复',invalid:'格式错误',unmatched:'需先配置范围',root_disabled:'根域名已停用',root_conflict:'已归属其他根域名'}
const accepted = new Set(['new','existing','reenable'])
const date = value => value ? dayjs(value).format('YYYY-MM-DD HH:mm:ss') : '—'
const domains = text => text.split(/[\s,;，；]+/).filter(Boolean)

export function KnownDomainImport({request,projectID=0,root,onClose,onImported}) {
  const [projects,setProjects]=useState([]),[project,setProject]=useState(Number(projectID)||0)
  const [text,setText]=useState(''),[note,setNote]=useState(''),[immediate,setImmediate]=useState(true)
  const [preview,setPreview]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState(''),[result,setResult]=useState(null)
  const revision=useRef(0)
  useEffect(()=>{let active=true;request('/projects').then(rows=>{if(active)setProjects(rows)}).catch(e=>{if(active)setError(e.message)});return()=>{active=false;revision.current++}},[request])
  const change = (setter,value) => {revision.current++;setter(value);setPreview(null);setError('');setResult(null)}
  async function validate() {
    const generation=revision.current;setBusy(true);setError('')
    try {const value=await request(`/projects/${project}/known-domains/preview`,'POST',{domains:domains(text),root_id:root?.id||0});if(generation===revision.current)setPreview(value)}
    catch(e){if(generation===revision.current)setError(e.message)} finally {setBusy(false)}
  }
  async function submit() {
    setBusy(true);setError('')
    try {const value=await request(`/projects/${project}/known-domains`,'POST',{domains:domains(text),root_id:root?.id||0,note,token:preview.token,immediate});setResult(value);setPreview(null);onImported?.(value)}
    catch(e){setError(e.message);setPreview(null)} finally {setBusy(false)}
  }
  return <Drawer title="导入已知域名" open width={800} onClose={busy?undefined:onClose} maskClosable={!busy} extra={<Button onClick={onClose} disabled={busy}>关闭</Button>}>
    <Space direction="vertical" style={{width:'100%'}} size="middle">
      <Text>所属项目</Text><Select aria-label="已知域名所属项目" style={{width:'100%'}} placeholder="选择项目" value={project||undefined} disabled={busy||!!root?.id} onChange={value=>change(setProject,value)} options={projects.map(p=>({value:p.id,label:p.name}))}/>
      <Text type="secondary">{root?.id?`归入当前根域名：${root.name}`:'自动匹配所选项目中最具体的根域名；已有种子保留原归属。'}</Text>
      <Input.TextArea aria-label="已知域名列表" value={text} onChange={e=>change(setText,e.target.value)} disabled={busy} rows={7} maxLength={2*1024*1024} placeholder={'每行一个完整域名，最多 10000 条\nadmin.example.com\napi-test.example.com'}/>
      <Upload accept=".txt,text/plain" showUploadList={false} disabled={busy} beforeUpload={async file=>{if(file.size>2*1024*1024){setError('TXT 文件不能超过 2 MiB');return false}try{const content=await file.text();change(setText,value=>value+'\n'+content)}catch(e){setError(e.message)}return false}}><Button disabled={busy} icon={<UploadOutlined/>}>上传 TXT</Button></Upload>
      <Input.TextArea aria-label="导入备注" value={note} onChange={e=>setNote(e.target.value)} disabled={busy} rows={2} maxLength={300} placeholder="备注，如人工排查发现（最多 300 字）"/>
      <Checkbox checked={immediate} onChange={e=>setImmediate(e.target.checked)} disabled={busy}>导入后立即检测这批域名</Checkbox>
      <Paragraph type="secondary">已启用种子持续参与后续周期扫描。立即检测只探测本批域名及其解析地址，沿用项目的私网、IPv6、端口及云入口策略。项目已有扫描时先保存种子，任务结束后可从管理入口再次发起检测。</Paragraph>
      {error&&<Alert showIcon type="error" message={error}/>}
      {result&&<Alert showIcon type={result.scan_error?'warning':'success'} message={`已纳入 ${result.count} 个已知域名`} description={result.scan_error || (result.scan_id?`检测任务 #${result.scan_id} 已创建，可在“任务”中查看。`:'后续项目扫描将自动带入这些种子。')}/>}
      <Button onClick={validate} disabled={!project||!domains(text).length||busy} loading={busy&&!preview}>校验并预览</Button>
      {preview&&<><Text>可导入 {preview.accepted} 条，跳过 {preview.rows.length-preview.accepted} 条；已有种子的备注保留。</Text><Table size="small" rowKey={(_,i)=>i} dataSource={preview.rows} pagination={{pageSize:10}} scroll={{x:650}} columns={[
        {title:'域名',render:(_,r)=><><div>{r.name||r.input}</div>{r.name&&r.name!==r.input&&<Text type="secondary">原始：{r.input}</Text>}</>},
        {title:'所属根域名',dataIndex:'root_name',render:v=>v||'—'},
        {title:'处理结果',render:(_,r)=><Space direction="vertical" size={0}><Tag color={accepted.has(r.status)?'green':'orange'}>{labels[r.status]}</Tag>{r.asset_exists&&<Text type="secondary">已有域名资产</Text>}</Space>},
      ]}/><Button type="primary" disabled={!preview.accepted||busy} loading={busy} onClick={submit}>确认导入 {preview.accepted} 条</Button></>}
    </Space>
  </Drawer>
}

export function KnownDomainsManager({project,request}) {
  const [data,setData]=useState({rows:[],total:0}),[page,setPage]=useState(1),[q,setQ]=useState(''),[revision,setRevision]=useState(0)
  const [loading,setLoading]=useState(false),[busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState(''),[selected,setSelected]=useState([])
  const [importing,setImporting]=useState(false),[editing,setEditing]=useState(null),[note,setNote]=useState('')
  const reload=()=>{setSelected([]);setRevision(n=>n+1)}
  useEffect(()=>{let active=true;setLoading(true);setError('');request(`/projects/${project.id}/known-domains?${new URLSearchParams({q,page,size:20})}`).then(value=>{if(active)setData(value)}).catch(e=>{if(active)setError(e.message)}).finally(()=>{if(active)setLoading(false)});return()=>{active=false}},[request,project.id,q,page,revision])
  async function update(row,body){setBusy(true);setError('');try{await request(`/projects/${project.id}/known-domains/${row.id}`,'PUT',body);setEditing(null);reload()}catch(e){setError(e.message)}finally{setBusy(false)}}
  async function scan(){setBusy(true);setError('');setNotice('');try{const result=await request(`/projects/${project.id}/known-domains/scan`,'POST',{ids:selected});setNotice(`检测任务 #${result.scan_id} 已创建`);reload()}catch(e){setError(e.message)}finally{setBusy(false)}}
  return <>
    <Space wrap style={{marginBottom:16}}><Button type="primary" onClick={()=>setImporting(true)}>导入已知域名</Button><Button onClick={scan} disabled={!selected.length||busy||loading} loading={busy}>检测所选（{selected.length}）</Button><Input.Search allowClear placeholder="搜索域名或备注" maxLength={256} onSearch={value=>{setQ(value);setPage(1);setSelected([])}}/><Button onClick={reload}>刷新</Button></Space>
    <Paragraph type="secondary">启用的种子在后续扫描中注入所属根域名；停用影响后续批次，已创建任务使用导入快照。历史资产及证据可在资产页追溯。</Paragraph>
    {error&&<Alert showIcon type="error" message={error}/ >}{notice&&<Alert showIcon type="success" message={notice}/>}
    <Table rowKey="id" size="small" loading={loading} dataSource={data.rows} scroll={{x:1000}} rowSelection={{selectedRowKeys:selected,onChange:setSelected,getCheckboxProps:r=>({disabled:!r.enabled||!r.root_enabled||busy})}} pagination={{current:page,pageSize:20,total:data.total,showSizeChanger:false,onChange:p=>{setPage(p);setSelected([])},showTotal:n=>`共 ${n} 条`}} columns={[
      {title:'域名',dataIndex:'name'}, {title:'根域名',render:(_,r)=><>{r.root_name}{!r.root_enabled&&<Tag>根域名已停用</Tag>}</>},
      {title:'来源',render:(_,r)=><><Tag>手动导入</Tag><div>{r.created_by_name}</div><Text type="secondary">{date(r.created_at)}</Text></>},
      {title:'备注',dataIndex:'note'}, {title:'最近 DNS 检测',dataIndex:'last_checked_at',render:date},
      {title:'最近纳入批次',render:(_,r)=>r.last_scan_id?`#${r.last_scan_id} · ${{queued:'排队中',running:'执行中',succeeded:'成功',partial:'部分成功',cancelled:'已取消'}[r.last_scan_status]||r.last_scan_status}`:'—'},
      {title:'启用',render:(_,r)=><Switch aria-label={`启用 ${r.name}`} checked={r.enabled} disabled={busy} onChange={enabled=>update(r,{enabled})}/>},
      {title:'操作',render:(_,r)=><Button type="link" disabled={busy} onClick={()=>{setEditing(r);setNote(r.note)}}>编辑备注</Button>},
    ]}/>
    {importing&&<KnownDomainImport request={request} projectID={project.id} onClose={()=>setImporting(false)} onImported={reload}/>}
    <Modal title="编辑已知域名备注" open={!!editing} onCancel={()=>setEditing(null)} onOk={()=>update(editing,{note})} confirmLoading={busy}><Input.TextArea aria-label="已知域名备注" rows={3} maxLength={300} value={note} onChange={e=>setNote(e.target.value)}/></Modal>
  </>
}
