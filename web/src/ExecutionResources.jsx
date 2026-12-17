import React, {useEffect, useState} from 'react'
import {Alert, Button, Col, Form, InputNumber, Row, Space, Table, Tag, Typography} from 'antd'

const {Paragraph, Text, Title} = Typography
const fields = [
  {name: 'workers', label: '阶段任务总并发', max: 16, help: '每个 Worker 同时领取的阶段任务总数。各阶段共享这个总上限，不是扫描批次数。'},
  {name: 'nmap_processes', label: '服务识别任务额度', max: 32, help: '每个 Worker 内所有任务共享的 NetProbe 服务识别额度；SYN 端口发现使用独立的端口探测额度。配置字段 nmap_processes 保留以兼容旧版本。'},
  {name: 'tls_processes', label: 'TLS 任务额度', max: 64, help: '每个 Worker 内所有任务共享的内置 TLS 探测额度。'},
  {name: 'screenshot_processes', label: '截图浏览器并发数', max: 8, help: '每个 Worker 同时运行的截图浏览器实例数；浏览器会派生辅助进程。'},
]
const stageFields = [
  {name:'passive',label:'被动发现'}, {name:'bruteforce',label:'字典枚举'}, {name:'dns',label:'DNS 解析'},
  {name:'ports',label:'端口发现'}, {name:'services',label:'服务识别'}, {name:'web',label:'Web 探测'}, {name:'tls',label:'TLS 探测'},
  {name:'risk',label:'DNS 与云入口风险检查'},
]
const matches = (a, b) => fields.every(f => a?.[f.name] === b?.[f.name]) && stageFields.every(f=>a?.stage_concurrency?.[f.name]===b?.stage_concurrency?.[f.name])

export default function ExecutionResources({request}) {
  const [form] = Form.useForm()
  const [data, setData] = useState(null), [error, setError] = useState(''), [saving, setSaving] = useState(false), [saved, setSaved] = useState(false)
  useEffect(() => {
    let active = true
    async function load(initial = false) {
      try {
        const result = await request('/execution-resources')
        if (!active) return
        setData(result); setError('')
        if (initial) form.setFieldsValue(result.config)
      } catch (e) { if (active) setError(e.message) }
    }
    load(true)
    const timer = setInterval(() => load(), 5000)
    return () => { active = false; clearInterval(timer) }
  }, [form, request])
  async function save(values) {
    setSaving(true); setSaved(false); setError('')
    try { setData(await request('/execution-resources', 'PUT', values)); setSaved(true) }
    catch (e) { setError(e.message) }
    finally { setSaving(false) }
  }
  const workers = data?.workers || [], online = workers.filter(w => w.online)
  return <>
    <Paragraph>配置适用于所有 Worker，每个 Worker 独立执行下列额度。多实例部署的总并发会随 Worker 数量增加。</Paragraph>
    <Paragraph><Text strong>端口发现探测总并发上限：2000</Text>。所有项目、所有 Worker 共享此额度，增加 Worker 不会扩大该上限；单次申请并发和每进程速率在项目策略中设置。</Paragraph>
    <Alert type="info" showIcon message="优先推进已开始的根域名" description="同一项目内优先推进更早开始的根域名，前置条件满足后继续 DNS、端口及应用探测；遇到依赖或阶段额度阻塞时，再调度其他可执行根域名。不同项目之间保留轮转。" style={{marginBottom:16}}/>
    <Alert type="info" showIcon message="保存后自动应用，无需重启" description="Worker 每 2 秒检查配置。发现变更后暂停领取新阶段，等待当前阶段自然完成，再统一切换额度并恢复执行。长时间运行的阶段会延迟生效；可在下方查看实际应用状态。" style={{marginBottom: 20}}/>
    {error && <Alert type="error" showIcon message={error} style={{marginBottom: 16}}/>}
    {saved && <Alert type="success" showIcon message="配置已保存，Worker 应用进度见下方。" style={{marginBottom: 16}}/>}
    {data && !data.configured && <Alert type="info" message="尚未初始化执行资源配置，当前表单为默认值。首次 Worker 启动会导入部署环境参数；也可直接保存本页配置。" style={{marginBottom: 16}}/>}
    <Form form={form} layout="vertical" onFinish={save} onValuesChange={() => setSaved(false)}>
      <Title level={5}>总并发与探测任务额度</Title>
      <Row gutter={24}>{fields.map(f => <Col xs={24} md={12} key={f.name}><Form.Item name={f.name} label={`${f.label}（1–${f.max}）`} extra={f.help} rules={[{required: true, type: 'integer', min: 1, max: f.max, message: `请输入 1–${f.max} 的整数`}]}><InputNumber aria-label={f.label} min={1} max={f.max} precision={0} disabled={!data} style={{width: '100%'}}/></Form.Item></Col>)}</Row>
      <Title level={5}>各阶段独立并发上限</Title>
      <Paragraph type="secondary">每项限制同时运行的该类阶段数；首轮和反馈轮共用额度。阶段上限不是预留槽位，实际调度还受总并发和依赖约束。端口阶段内部提前执行的服务 / Web / TLS 也计入对应阶段额度；额度已满时延后至正式阶段执行。</Paragraph>
      <Row gutter={24}>{stageFields.map(f=><Col xs={24} md={12} lg={8} key={f.name}><Form.Item name={['stage_concurrency',f.name]} label={`${f.label}阶段并发（1–16）`} rules={[{required:true,type:'integer',min:1,max:16,message:'请输入 1–16 的整数'}]}><InputNumber aria-label={`${f.label}阶段并发`} min={1} max={16} precision={0} disabled={!data} style={{width:'100%'}}/></Form.Item></Col>)}</Row>
      <Paragraph type="secondary">例如：总并发 6，字典枚举 / 端口发现各 1，其余阶段各 2，可减少耗时阶段占满执行槽位的情况。首次启动时，各阶段上限按部署总并发初始化，可按机器资源调整。</Paragraph>
      <Button type="primary" htmlType="submit" loading={saving} disabled={!data}>保存执行资源配置</Button>
    </Form>
    <Paragraph type="secondary" style={{marginTop: 16}}>项目级服务识别 / TLS 子任务并行数、探测并发及速率预算仍在「项目 → 编辑策略」配置；实际并行数同时受项目策略与 Worker 额度约束。截图是否启用也由项目策略决定。页面配置保存后优先于启动环境变量，重启仍保留。</Paragraph>
    <Title level={5}>Worker 应用状态 <Text type="secondary">（每 5 秒刷新）</Text></Title>
    {data && !online.length && <Alert type="warning" showIcon message="暂无在线 Worker 上报状态，保存的配置将在 Worker 启动后应用。" style={{marginBottom: 16}}/>}
    <Table size="small" rowKey="worker_id" dataSource={workers} scroll={{x: 950}} pagination={{pageSize: 10, showSizeChanger: false}} columns={[
      {title: 'Worker', dataIndex: 'worker_id'},
      {title: '状态', render: (_, w) => !w.online ? <Tag>离线</Tag> : w.state === 'draining' ? <Tag color="processing">等待当前阶段完成</Tag> : matches(w.resources, data.config) ? <Tag color="success">已应用</Tag> : <Tag color="warning">待应用</Tag>},
      {title: '实际生效额度', render: (_, w) => <><Space wrap>{fields.map(f => <Tag key={f.name}>{f.label} {w.resources?.[f.name] ?? '—'}</Tag>)}</Space><Space wrap style={{marginTop:6}}>{stageFields.map(f=><Tag color="blue" key={f.name}>{f.label} {w.resources?.stage_concurrency?.[f.name] ?? '—'}</Tag>)}</Space></>},
      {title: '最近上报', dataIndex: 'last_seen', render: v => new Date(v).toLocaleString()},
    ]}/>
  </>
}
