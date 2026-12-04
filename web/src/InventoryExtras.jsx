import React, {useState} from 'react'
import {Alert, Button, Collapse, Image, Input, Modal, Select, Space, Table, Tag, Typography} from 'antd'
import {diffFields} from './asset-diff'
import {inventoryURL, inventoryActionURL} from './inventory-url'

const {Text} = Typography
const reviews = {unreviewed: '待确认', confirmed: '已确认自有', dependency: '第三方依赖', excluded: '已排除'}
const sameURL = (a, b) => { try { return new URL(a).href === new URL(b).href } catch { return a === b } }

export function FieldDiff({before, after}) {
  const rows = diffFields(before ?? {}, after ?? {})
  const value = (v, present) => present ? JSON.stringify(v, null, 2) : '（字段不存在）'
  return <><Table size="small" rowKey="path" dataSource={rows} pagination={{pageSize: 20}} scroll={{x: 650}} columns={[
    {title: '字段路径', dataIndex: 'path', render: v => <code className="inventory-diff-path">{v}</code>},
    {title: '变化', dataIndex: 'change', render: v => <Tag color={{added: 'green', removed: 'red', changed: 'orange'}[v]}>{{added: '新增字段', removed: '删除字段', changed: '修改字段'}[v]}</Tag>},
    {title: '变化前', render: (_, r) => <pre className="inventory-field-before">{value(r.before, r.hasBefore)}</pre>},
    {title: '变化后', render: (_, r) => <pre className="inventory-field-after">{value(r.after, r.hasAfter)}</pre>},
  ]} locale={{emptyText: '没有字段变化'}}/><Collapse items={[{key: 'raw', label: '查看完整 JSON', children: <div className="inventory-diff"><pre className="inventory-json">{JSON.stringify(before, null, 2)}</pre><pre className="inventory-json">{JSON.stringify(after, null, 2)}</pre></div>}]}/></>
}

export function BulkReview({root, ids, request, onSaved}) {
  const [open, setOpen] = useState(false), [status, setStatus] = useState('unreviewed'), [note, setNote] = useState(''), [busy, setBusy] = useState(false), [error, setError] = useState('')
  async function save() {
    setBusy(true); setError('')
    try { await request(inventoryActionURL(root, 'reviews'), 'PUT', {ids, status, note}); setOpen(false); onSaved() } catch (e) { setError(e.message) } finally { setBusy(false) }
  }
  return <><Button disabled={!ids.length} onClick={() => { setError(''); setOpen(true) }}>批量归属确认（{ids.length}）</Button><Modal open={open} title={`确认 ${ids.length} 条资产归属`} onCancel={() => setOpen(false)} onOk={save} confirmLoading={busy} okText="保存" cancelText="取消" destroyOnClose><Space direction="vertical" style={{width: '100%'}}><Text type="secondary">对勾选资产统一设置状态和备注；每条资产均保留修改前后的审计记录。</Text><Select aria-label="批量归属状态" value={status} onChange={setStatus} options={Object.entries(reviews).map(([value, label]) => ({value, label}))}/><Input.TextArea aria-label="批量归属备注" value={note} maxLength={1000} rows={3} onChange={e => setNote(e.target.value)}/>{error && <Alert type="error" message={error}/>}</Space></Modal></>
}

export function Screenshot({root, asset, shot}) {
  const [failed, setFailed] = useState(false)
  return <figure className="inventory-screenshot">{shot.error ? <Alert type="warning" message="截图采集失败" description={shot.error}/> : failed ? <Alert type="info" message="截图已过期或暂不可用"/> : <Image loading="lazy" width="100%" src={`/api${inventoryURL(root, `/${asset.id}/screenshots/${shot.id}`)}`} alt={`${shot.url} · ${shot.ip}`} onError={() => setFailed(true)}/>}
    <figcaption><Text code>{shot.ip}</Text>{shot.root_name && <Tag>{shot.root_name}</Tag>}<Text type="secondary">{shot.captured_at ? new Date(shot.captured_at).toLocaleString() : ''}</Text>{shot.final_url && !sameURL(shot.final_url, shot.url) && <div>跳转到：{shot.final_url}</div>}</figcaption>
  </figure>
}

export function ScreenshotGallery({root, asset, compact = false}) {
  const shots = ['root', 'aggregate'].includes(asset.data_scope) && Array.isArray(asset.data?.screenshots) ? asset.data.screenshots : []
  const shown = compact ? shots.slice(0, 1) : shots
  return <>{!shots.length ? <Text type="secondary">暂无截图，可在项目扫描策略中启用 Web 截图后扫描。</Text> : shown.map((shot, i) => <Screenshot key={`${shot.id || shot.ip}:${i}`} root={root} asset={asset} shot={shot}/>)}{compact && shots.length > 1 && <Text type="secondary">共 {shots.length} 个后端截图，详情查看全部</Text>}</>
}
