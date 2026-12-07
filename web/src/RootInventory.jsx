import React, {useEffect, useState} from 'react'
import {Alert, Button, Card, Checkbox, Collapse, Descriptions, Drawer, Empty, Input, Modal, Popover, Select, Space, Spin, Table, Tabs, Tag, Typography} from 'antd'
import {DownloadOutlined, GlobalOutlined, ReloadOutlined, SettingOutlined} from '@ant-design/icons'
import dayjs from 'dayjs'
import {BulkReview, FieldDiff, ScreenshotGallery} from './InventoryExtras'
import {inventoryURL, inventoryActionURL} from './inventory-url'
import CloudEntryEvidence from './CloudEntryEvidence'
import RiskEvidence, {RiskReview, riskTypes, riskStates, reviewStates} from './RiskEvidence'

const {Text, Paragraph, Title} = Typography
const types = {domain: '域名', ip: 'IP', ports: '端口与服务', web: 'Web', certificate: '证书', risk: 'DNS / 云入口风险', candidate: '关联候选', dns: 'DNS 记录', tls: 'TLS 绑定'}
const kindLabels = {...types, endpoint: 'TCP 端点', service: '服务', dns: 'DNS 记录', tls: 'TLS 绑定'}
const reviews = {unreviewed: '待确认', confirmed: '已确认自有', dependency: '第三方依赖', excluded: '已排除'}
const networkLabels = {external: '外网', internal: '内网', mixed: '内外网', unknown: '未判定'}
function NetworkTag({row}) {
  return <Tag color={{external:'blue',internal:'orange',mixed:'purple'}[row.network_scope]}>{networkLabels[row.network_scope] || '未判定'}</Tag>
}
const categories = {initial: '初始发现', new: '新增', changed: '变化', reappeared: '重新出现'}
const relationNames = {resolves_to: '解析到', exposes: '暴露端口', runs: '运行服务', serves: '提供 Web', hosts_web: '承载 Web', dns_record: 'DNS 记录', tls_binding: 'TLS 绑定', presents: '使用证书', names: '证书声明域名', web_tls_backend: 'Web 后端 TLS', resolves_via_ip: '同 IP 解析域名', service_via_endpoint: '端口运行服务'}
const date = value => value ? dayjs(value).format('YYYY-MM-DD HH:mm:ss') : '—'
const json = value => JSON.stringify(value, null, 2)
const values = value => [...new Set((Array.isArray(value) ? value : [value]).flat().filter(v => v !== undefined && v !== null && v !== ''))]
const display = value => values(value).map(v => typeof v === 'object' ? JSON.stringify(v) : String(v)).join('、') || '—'
const samples = (row, kind) => row.related?.[kind]?.samples || []
const backends = row => Array.isArray(row.data?.backends) ? row.data.backends : []
const service = row => row.service_data || (row.kind === 'service' ? row.data : {})

function useRemote(request, url) {
  const [state, setState] = useState({data: null, loading: true, error: ''})
  const [revision, setRevision] = useState(0)
  useEffect(() => {
    let active = true
    setState({data: null, loading: true, error: ''})
    request(url).then(data => { if (active) setState({data, loading: false, error: ''}) }).catch(e => { if (active) setState({data: null, loading: false, error: e.message}) })
    return () => { active = false }
  }, [request, url, revision])
  return {...state, reload: () => setRevision(n => n + 1)}
}

function ErrorMessage({remote}) {
  return remote.error ? <Alert type="error" showIcon message={remote.error} action={<Button onClick={remote.reload}>重试</Button>}/> : null
}

function ReviewTag({row}) {
  const status = row.review_status || 'unreviewed'
  return <Tag color={{confirmed: 'green', dependency: 'blue', excluded: 'default'}[status]}>{reviews[status]}</Tag>
}

function CertificateExpiry({value}) {
  if (!value || !dayjs(value).isValid()) return <Text type="secondary">未采集</Text>
  const days = dayjs(value).diff(dayjs(), 'day')
  return <Space direction="vertical" size={0}><span>{dayjs(value).format('YYYY-MM-DD')}</span><Tag color={dayjs(value).isBefore(dayjs()) ? 'red' : days < 30 ? 'orange' : 'green'}>{dayjs(value).isBefore(dayjs()) ? '已过期' : days < 30 ? `${days} 天内到期` : '有效期内'}</Tag></Space>
}

function RelatedPreview({row, kind, onOpen}) {
  const total = Number(row.related?.[kind]?.total || 0)
  if (!total) return '—'
  return <Space direction="vertical" size={0}>{samples(row, kind).map(a => <Button type="link" size="small" className="inventory-link" key={a.id} onClick={() => onOpen(a.id)}>{a.key}</Button>)}{total > 5 && <Text type="secondary">共 {total} 个，详情查看全部</Text>}</Space>
}

function RootLinks({row, onSelectRoot}) {
  return row.roots?.length ? <Space wrap>{row.roots.map(r => <Button type="link" size="small" key={r.id} onClick={() => onSelectRoot(r)}>{r.name}</Button>)}</Space> : <Text type="secondary">未关联根域名</Text>
}

function tableColumns(kind, onOpen, root, onSelectRoot) {
  const open = row => <Button type="link" className="inventory-link" onClick={() => onOpen(row.id)}>{row.key}</Button>
  const col = (key, title, render, width = 180) => ({key, title, width, render: (_, row) => render(row)})
  const specific = {
    risk: [col('key','业务域名',r=><Button type="link" onClick={()=>onOpen(r.id)}>{r.data?.host || r.key}</Button>,260),col('type','风险类型',r=>riskTypes[r.data?.risk_type]),col('status','自动复核',r=>riskStates[r.data?.status]),col('disposition','人工处置',r=>reviewStates[r.risk_review_status]),col('takeover','接管可行性',()=> '未确认'),col('rule','规则',r=>r.data?.rule_id || '—')],
    domain: [col('key', '域名', open, 260), col('ips', '解析 IP（累计）', r => <RelatedPreview row={r} kind="ip" onOpen={onOpen}/>), col('cname', 'CNAME', r => display(samples(r, 'dns').flatMap(d => d.data?.cname || []))), col('webs', 'Web 数量', r => r.related?.web?.total || 0, 110)],
    ip: [col('key', 'IP 地址', open, 220), col('domains', '关联域名（累计）', r => <RelatedPreview row={r} kind="domain" onOpen={onOpen}/>), col('ports', '开放端口（累计）', r => <RelatedPreview row={r} kind="endpoint" onOpen={onOpen}/>), col('services', '服务预览', r => display(samples(r, 'service').map(a => a.data?.name))), col('cdn', 'CDN 证据预览', r => display([...samples(r, 'endpoint').map(a => a.data?.cdn_name), ...samples(r, 'web').flatMap(a => backends(a).filter(b => b.ip === r.key).map(b => b.cdn_name))]))],
    ports: [col('key', 'IP : 端口', open, 230), col('protocol', '传输协议', r => r.data?.transport || 'TCP', 110), col('name', '服务名称', r => service(r).name || '未识别', 140), col('product', '产品 / 版本', r => display([service(r).product, service(r).version])), col('domains', '同 IP 解析域名（累计）', r => <RelatedPreview row={r} kind="domain" onOpen={onOpen}/>), col('tunnel', '隧道协议', r => service(r).tunnel || '—', 110)],
    web: [col('key', 'URL', r => <>{open(r)}{r.redirect_target_id && <Tag>跳转入口</Tag>}</>, 280), col('title', '页面标题（各后端）', r => display(backends(r).map(b => b.title))), col('status', 'HTTP 状态', r => display(backends(r).map(b => b.status_code)), 110), col('tech', '技术 / Web 服务', r => display(backends(r).flatMap(b => [...(b.tech || []), b.webserver]))), col('backends', '后端 IP 数', r => values(backends(r).map(b => b.ip)).length, 110), col('redirects', '跳转入口', r => Number(r.redirect_count) ? <Button type="link" onClick={()=>onOpen(r.id)}>{r.redirect_count} 个</Button> : '—', 110)],
    certificate: [col('key', '证书主体 / SHA-256', r => <><Button type="link" className="inventory-link" onClick={() => onOpen(r.id)}>{r.data?.subject_cn || '未提供主体名称'}</Button><Paragraph className="inventory-fingerprint" copyable={{text: r.key}} ellipsis={{tooltip: r.key}}>{r.key}</Paragraph></>, 260), col('issuer', '签发者', r => r.data?.issuer_dn || '—', 240), col('expires', '到期时间', r => <CertificateExpiry value={r.data?.not_after}/>), col('domains', '声明域名', r => <Paragraph style={{maxWidth:240,marginBottom:0,wordBreak:'break-all'}} ellipsis={{rows:3,expandable:'collapsible',symbol:expanded=>expanded?'收起':`展开全部（${values(r.data?.subject_an).length}）`}}>{display(r.data?.subject_an)}</Paragraph>, 240), col('usage', '使用关系（累计）', r => `${Number(r.related?.tls?.total || 0)} TLS / ${Number(r.related?.web?.total || 0)} Web`, 150)],
    candidate: [col('key', '候选域名', open, 260), col('reason', '发现原因', r => r.data?.reason === 'outside root scope' ? '证书名称等证据关联，位于根域名范围外' : r.data?.reason || '关联证据'), col('certs', '关联证书（累计）', r => r.related?.certificate?.total || 0, 150)],
    dns: [col('key', '查询域名', open, 260), col('a', 'A / AAAA', r => display([...(r.data?.a || []), ...(r.data?.aaaa || [])])), col('cname', 'CNAME', r => display(r.data?.cname))],
    tls: [col('key', 'TLS 绑定', open, 300), col('host', 'Host / SNI', r => r.data?.host), col('ip', '连接 IP', r => r.data?.ip), col('version', 'TLS 版本', r => r.data?.tls_version)],
  }
  return [...specific[kind], col('network', '网络范围', r => <NetworkTag row={r}/>, 110), ...(!root.id ? [col('project', '项目', r => r.project_name, 150), col('roots', '关联根域名（累计）', r => <RootLinks row={r} onSelectRoot={onSelectRoot}/>, 230)] : []), ...(kind==='risk'?[]:[col('review', '归属确认', r => <ReviewTag row={r}/>, 130)]), col('seen', root.id ? '本根域名最近观测' : '最近观测', r => <>{date(r.root_last_seen)}{r.inactive && <Tag>已标记失活</Tag>}</>, 190)]
}

function exportPage(rows, kind) {
  const fields = ['project_id', 'project_name', 'kind', 'key', 'roots', 'network_scope', 'network_evidence', 'review_status', 'root_last_seen', 'data', 'service_data', 'related',...(kind==='risk'?['risk_review_status','risk_review_note']:[]),...(kind==='web'?['redirect_target_key','redirect_count']:[])]
  const csv = value => { let s = typeof value === 'object' && value !== null ? JSON.stringify(value) : String(value ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; return `"${s.replaceAll('"', '""')}"` }
  const blob = new Blob(['\ufeff', fields.join(','), '\r\n', rows.map(r => fields.map(f => csv(r[f])).join(',')).join('\r\n')], {type: 'text/csv;charset=utf-8'})
  const url = URL.createObjectURL(blob), a = document.createElement('a')
  a.href = url; a.download = `${kind}-当前页.csv`; a.click(); URL.revokeObjectURL(url)
}

function InventoryTable({root, kind, network, request, onOpen, onSelectRoot}) {
  const [q, setQ] = useState(''), [review, setReview] = useState(''), [activity, setActivity] = useState(''), [sort, setSort] = useState('seen'), [direction, setDirection] = useState('desc')
  const [page, setPage] = useState(1), [size, setSize] = useState(20), [view, setView] = useState('table'), [hidden, setHidden] = useState([])
  const [specific, setSpecific] = useState({}), [selected, setSelected] = useState([])
  const filters = {kind, network, q, review, activity, sort, direction, ...specific}
  const remote = useRemote(request, inventoryURL(root, '', {...filters, page, size}))
  const rows = remote.data?.rows || [], columns = tableColumns(kind, onOpen, root, onSelectRoot)
  const reset = setter => value => { setter(value); setPage(1); setSelected([]) }
  const field = (name, value) => { setSpecific(v => ({...v, [name]: value})); setPage(1); setSelected([]) }
  const changeSort = (key, dir) => {setSort(key); setDirection(dir); setPage(1); setSelected([])}
  return <>
    <div className="inventory-toolbar">
      <Input.Search allowClear maxLength={256} placeholder={`搜索${types[kind]}标识或属性`} onSearch={reset(setQ)}/>
      {kind==='risk'?<><Select aria-label="风险自动复核筛选" value={specific.risk_status || ''} onChange={v=>field('risk_status',v)} options={[{value:'',label:'全部复核状态'},...Object.entries(riskStates).map(([value,label])=>({value,label}))]}/><Select aria-label="风险处置筛选" value={specific.risk_review || ''} onChange={v=>field('risk_review',v)} options={[{value:'',label:'全部处置状态'},...Object.entries(reviewStates).map(([value,label])=>({value,label}))]}/></>:<><Select aria-label="归属筛选" value={review} onChange={reset(setReview)} options={[{value: '', label: '全部归属状态'}, ...Object.entries(reviews).map(([value, label]) => ({value, label}))]}/>
      <Select aria-label="资产状态筛选" value={activity} onChange={reset(setActivity)} options={[{value: '', label: '全部资产状态'}, {value: 'observed', label: '未标记失活'}, {value: 'inactive', label: '已标记失活'}]}/></>}
      {!root.id && <Select aria-label="根域名关联筛选" value={specific.association || ''} onChange={v => field('association', v)} options={[{value: '', label: '全部关联状态'}, {value: 'linked', label: '已关联根域名'}, {value: 'unlinked', label: '未关联根域名'}]}/>}
      <Select aria-label="排序字段" value={sort} onChange={v => changeSort(v, v === 'seen' ? 'desc' : 'asc')} options={columns.map(c => ({value: c.key, label: c.title}))}/>
      <Select aria-label="排序方向" value={direction} onChange={v => changeSort(sort, v)} options={[{value: 'asc', label: '升序'}, {value: 'desc', label: '降序'}]}/>
      {kind === 'ports' && <><Input.Search aria-label="端口筛选" placeholder="精确端口，如 443" type="number" min={1} max={65535} allowClear onSearch={v => field('port', v)}/><Input.Search aria-label="服务名称筛选" placeholder="服务名称，如 https" allowClear maxLength={100} onSearch={v => field('service', v)}/></>}
      {kind === 'web' && <><Input.Search aria-label="HTTP 状态码筛选" placeholder="精确 HTTP 状态码" type="number" min={100} max={599} allowClear onSearch={v => field('http_status', v)}/><Input.Search aria-label="技术指纹筛选" placeholder="技术指纹，如 nginx" allowClear maxLength={100} onSearch={v => field('tech', v)}/><Text type="secondary">组合条件匹配同一个后端</Text></>}
      {kind === 'certificate' && <><label>到期日期从 <Input aria-label="证书到期起始日期" type="date" value={specific.expires_from || ''} onChange={e => field('expires_from', e.target.value)}/></label><label>至 <Input aria-label="证书到期结束日期" type="date" value={specific.expires_to || ''} onChange={e => field('expires_to', e.target.value)}/></label><Text type="secondary">按 UTC 日期，包含结束日</Text></>}
      <Popover title="显示列" trigger="click" content={<Checkbox.Group value={columns.filter(c => !hidden.includes(c.key)).map(c => c.key)} onChange={keys => setHidden(columns.filter(c => !keys.includes(c.key) && c.key !== 'key').map(c => c.key))} options={columns.map(c => ({value: c.key, label: c.title, disabled: c.key === 'key'}))}/> }><Button icon={<SettingOutlined/>}>列</Button></Popover>
      <Button icon={<DownloadOutlined/>} disabled={!rows.length} onClick={() => exportPage(rows, kind)}>导出当前页</Button>
      <Button icon={<DownloadOutlined/>} href={`/api${inventoryURL(root, '/export', filters)}`} disabled={!remote.data?.total || remote.loading || !!remote.error}>导出全部筛选结果</Button>
      {kind!=='risk' && <BulkReview root={root} ids={selected} request={request} onSaved={() => { setSelected([]); remote.reload() }}/>}
      {kind === 'web' && <Select aria-label="Web 展示方式" value={view} onChange={v => {setView(v);setSelected([])}} options={[{value: 'table', label: '表格'}, {value: 'cards', label: '截图卡片'}]}/>}
      {kind === 'web' && <Checkbox checked={specific.include_redirects==='true'} onChange={e=>field('include_redirects',e.target.checked?'true':'')}>包含跳转入口</Checkbox>}
    </div>
    <ErrorMessage remote={remote}/>
    {kind === 'web' && <Paragraph type="secondary">默认将已验证的同主机 HTTP → HTTPS、根域名裸域 → www 的 301 跳转归入主入口；Web 页签数量不含已归并的跳转入口。勾选后可查询和导出全部入口。</Paragraph>}
    {view === 'cards' && <Spin spinning={remote.loading}><div className="inventory-web-cards">{rows.map(r => <Card key={r.id} size="small" title={<Button type="link" className="inventory-link" onClick={() => onOpen(r.id)}>{r.key}</Button>} extra={<ReviewTag row={r}/>}>
      <NetworkTag row={r}/>{r.redirect_target_id && <Tag>跳转入口</Tag>}{Number(r.redirect_count)>0 && <Tag>跳转入口：{r.redirect_count}</Tag>}
      {!root.id && <><Tag>{r.project_name}</Tag><RootLinks row={r} onSelectRoot={onSelectRoot}/></>}
      <ScreenshotGallery root={root} asset={r} compact/><Title level={5}>{display(backends(r).map(b => b.title))}</Title><Paragraph type="secondary">{display(backends(r).flatMap(b => b.tech || []))}</Paragraph><Space wrap><Tag>HTTP {display(backends(r).map(b => b.status_code))}</Tag><Tag>{values(backends(r).map(b => b.ip)).length} 个后端 IP</Tag></Space><div className="inventory-card-time">最近观测：{date(r.root_last_seen)}</div></Card>)}</div>{!remote.loading && !rows.length && <Empty description="没有匹配的 Web 资产"/>}</Spin>}
    <Table rowKey="id" size="small" rowSelection={kind==='risk'?undefined:{selectedRowKeys: selected, onChange: setSelected}} loading={remote.loading} dataSource={view === 'cards' ? [] : rows} columns={columns.filter(c => !hidden.includes(c.key)).map(c => ({...c, sorter: true, sortOrder: sort === c.key ? (direction === 'asc' ? 'ascend' : 'descend') : null}))} scroll={{x: 'max-content'}}
      onChange={(_, __, sorter, extra) => {if (extra.action === 'sort') changeSort(sorter.order ? sorter.columnKey : 'seen', sorter.order === 'ascend' ? 'asc' : 'desc')}}
      className={view === 'cards' ? 'inventory-pagination-only' : ''} pagination={{current: page, pageSize: size, total: Number(remote.data?.total || 0), showSizeChanger: true, showTotal: n => `共 ${n} 条`, onChange: (p, s) => { setPage(s === size ? p : 1); setSize(s); setSelected([]) }}}/>
    <Text type="secondary">关联列展示累计证据；最多预览 5 项，完整关联可在详情中分页查看。归属状态为同项目共享的人工确认结果。</Text>
    <Paragraph type="secondary">点击表头可切换升序 / 降序，排序覆盖全部筛选结果，导出保持相同顺序。多值字段取完整证据中的最小值排序，数量按总数、IP 按地址、端口及状态码按数值、日期按时间排序；空值始终置后。证书使用关系按 TLS 与 Web 总数排序，归属顺序为待确认、自有、第三方、已排除。</Paragraph>
  </>
}

function RelatedTable({root, asset, kind, request, onOpen}) {
  const [page, setPage] = useState(1)
  const remote = useRemote(request, inventoryURL(root, `/${asset.id}/links`, {kind, page, size: 20}))
  const field = (key, title) => ({key, title, render: (_, r) => display(r.data?.[key])})
  const columns = kind === 'dns' ? [field('a', 'A'), field('aaaa', 'AAAA'), field('cname', 'CNAME'), field('mx', 'MX'), field('ns', 'NS'), field('txt', 'TXT'), field('status', '解析状态')] : kind === 'tls' ? [field('host', 'SNI / Host'), field('ip', '连接 IP'), field('port', '端口'), field('tls_version', 'TLS 版本'), field('cipher', '密码套件'), field('certificate', '证书指纹')] : [
    {title: '关系', render: (_, r) => `${r.direction === 'in' ? '←' : '→'} ${relationNames[r.relation_type] || r.relation_type}`},
    {title: '类型', dataIndex: 'kind', render: v => kindLabels[v] || v},
    {title: '关联资产', render: (_, r) => <Button type="link" className="inventory-link" onClick={() => onOpen(r.id)}>{r.kind === 'certificate' ? r.data?.subject_cn || r.key : r.key}</Button>},
  ]
  return <><ErrorMessage remote={remote}/><Table size="small" rowKey={r => `${r.evidence_root_id}:${r.relation_type}:${r.relation_id}:${r.id}`} loading={remote.loading} dataSource={remote.data?.rows || []} columns={[...columns, ...(!root.id ? [{title: '证据根域名', dataIndex: 'evidence_root_name'}] : []), {title: '最近证据', dataIndex: 'relation_seen', render: date}, ...(kind ? [{title: '详情', render: (_, r) => <Button type="link" onClick={() => onOpen(r.id)}>查看</Button>}] : [])]} scroll={{x: 'max-content'}} pagination={{current: page, pageSize: 20, total: Number(remote.data?.total || 0), showSizeChanger: false, onChange: setPage}}/></>
}

function ReviewEditor({asset, request, onSaved}) {
  const [status, setStatus] = useState(asset.review_status), [note, setNote] = useState(asset.review_note || ''), [busy, setBusy] = useState(false), [error, setError] = useState('')
  async function save() {
    setBusy(true); setError('')
    try { await request(`/assets/${asset.id}/review`, 'PUT', {status, note}); onSaved() } catch (e) { setError(e.message) } finally { setBusy(false) }
  }
  return <Space direction="vertical" style={{width: '100%'}}><Text type="secondary">人工确认适用于同项目的这条资产。共享 IP 或证书的关联不会自动确认为自有。</Text><Select aria-label="归属确认" value={status} onChange={setStatus} options={Object.entries(reviews).map(([value, label]) => ({value, label}))}/><Input.TextArea value={note} maxLength={1000} onChange={e => setNote(e.target.value)} placeholder="确认依据 / 第三方依赖说明" rows={3}/>{error && <Alert type="error" message={error}/>}<Button type="primary" loading={busy} onClick={save}>保存归属确认</Button><Text type="secondary">{asset.reviewed_by ? `${asset.reviewed_by} · ${date(asset.reviewed_at)}` : '尚未人工确认'}</Text></Space>
}

function ReviewHistory({root, asset, request}) {
  const [before, setBefore] = useState(0), [pages, setPages] = useState([])
  const remote = useRemote(request, inventoryURL(root, `/${asset.id}/reviews`, {before}))
  return <><Text type="secondary">项目级归属修改历史（包括单条和批量操作）；本功能启用前的历史操作无法追溯。</Text><ErrorMessage remote={remote}/><Table rowKey="id" size="small" loading={remote.loading} dataSource={remote.data?.rows || []} pagination={false} columns={[
    {title: '修改时间', dataIndex: 'updated_at', render: date}, {title: '操作人', dataIndex: 'username'},
    {title: '原状态', dataIndex: 'before_status', render: v => reviews[v]}, {title: '新状态', dataIndex: 'status', render: v => reviews[v]},
    {title: '原备注', dataIndex: 'before_note'}, {title: '新备注', dataIndex: 'note'},
  ]} scroll={{x: 'max-content'}}/><Space className="inventory-pager"><Button disabled={!pages.length || remote.loading} onClick={() => {setBefore(pages.at(-1));setPages(p => p.slice(0,-1))}}>上一页</Button><Button disabled={!remote.data?.has_more || remote.loading} onClick={() => {setPages(p => [...p,before]);setBefore(remote.data.rows.at(-1).id)}}>下一页</Button></Space></>
}

function InactiveEditor({asset, request, onSaved}) {
  const [reason, setReason] = useState(''), [busy, setBusy] = useState(false), [error, setError] = useState('')
  async function save() {
    setBusy(true); setError('')
    try { await request(`/assets/${asset.id}/inactive`, 'PUT', {reason}); onSaved() } catch (e) { setError(e.message) } finally { setBusy(false) }
  }
  return <Space direction="vertical" style={{width: '100%'}}><Text type="secondary">失活标记适用于项目内资产，再次观测会记录重新出现。</Text>{asset.inactive ? <Tag>已人工标记失活</Tag> : <><Input.TextArea aria-label="失活依据" value={reason} maxLength={1000} onChange={e => setReason(e.target.value)} placeholder="核查后填写失活依据"/><Button disabled={reason.trim().length < 3} loading={busy} onClick={save}>标记失活</Button></>}{error && <Alert type="error" message={error}/>}</Space>
}

function AssetDetails({root, id, request, onClose, onOpen, onChanged, onOpenAsset, onSelectRoot}) {
  const [before, setBefore] = useState(0), [history, setHistory] = useState([]), [tab, setTab] = useState('overview')
  const remote = useRemote(request, inventoryURL(root, `/${id}`, {before}))
  const asset = remote.data?.asset
  const data = asset?.data || {}
  const overview = asset && <>
    <Space wrap><Tag>{kindLabels[asset.kind] || asset.kind}</Tag>{asset.kind==='risk'?<Tag>{reviewStates[asset.risk_review_status]}</Tag>:<ReviewTag row={asset}/>} {asset.inactive && <Tag>已标记失活</Tag>}</Space>
    <Title level={4}>{asset.kind === 'certificate' ? data.subject_cn || '证书' : asset.key}</Title>
    <Paragraph copyable className="inventory-detail-key">{asset.key}</Paragraph>
    <Descriptions size="small" column={2} items={[
      {key: 'scope', label: '发现上下文', children: root.name},
      {key: 'project', label: '项目', children: asset.project_name},
      ...(!root.id ? [{key: 'source', label: '属性来源', children: asset.data_scope === 'aggregate' ? '各根域名最近观测汇总' : asset.data_root_name || '项目资产记录'}] : []),
      {key: 'roots', label: '关联根域名', children: <RootLinks row={asset} onSelectRoot={onSelectRoot}/>},
      {key: 'seen', label: root.id ? '本根域名最近观测' : '最近观测', children: date(asset.root_last_seen)},
      {key: 'first', label: '项目首次发现', children: date(asset.first_seen)},
      {key: 'last', label: '项目最近发现', children: date(asset.last_seen)},
    ]}/>
    {asset.data_scope === 'project' && <Alert type="info" message={root.id ? '此根域名仅有关系证据，以下属性来自项目资产最近记录。' : '暂无观测记录，以下属性来自项目资产记录。'}/>}
    {!root.id && <Alert type="info" message={asset.data_scope === 'aggregate' ? 'Web 后端和截图汇总各根域名的最近观测，并标注来源；不代表当前实时状态。' : '属性展示最近观测；关联关系为累计证据。可选择关联根域名查看对应上下文。'}/>}
    {asset.kind === 'domain' && <Descriptions title="域名解析与应用" column={1} items={[
      {key: 'risks', label: 'DNS / 云入口风险', children: <RelatedPreview row={asset} kind="risk" onOpen={onOpen}/>},
      {key: 'ips', label: '解析 IP（累计）', children: <RelatedPreview row={asset} kind="ip" onOpen={onOpen}/>},
      {key: 'cname', label: 'CNAME', children: display(samples(asset, 'dns').flatMap(d => d.data?.cname || []))},
      {key: 'webs', label: 'Web', children: <RelatedPreview row={asset} kind="web" onOpen={onOpen}/>},
    ]}/>}
    {asset.kind === 'ip' && <Descriptions title="网络关联" column={1} items={[
      {key: 'domains', label: '关联域名（累计）', children: <RelatedPreview row={asset} kind="domain" onOpen={onOpen}/>},
      {key: 'ports', label: '开放端口（累计）', children: <RelatedPreview row={asset} kind="endpoint" onOpen={onOpen}/>},
    ]}/>}
    <Descriptions title="网络范围" column={1} items={[
      {key:'network',label:'分类',children:<NetworkTag row={asset}/>},
      {key:'evidence',label:'IP 依据',children:asset.network_evidence?.length ? <Space wrap>{asset.network_evidence.map(e=><Tag key={e.ip}>{e.ip} · {networkLabels[e.network]}</Tag>)}</Space> : '暂无可判定的 IP 证据'},
    ]}/>
    {asset.kind === 'risk' && <RiskEvidence data={data}/>}
    {asset.redirect_target_id && <Alert type="info" message="已归并的规范化跳转入口" description={<Button type="link" onClick={()=>onOpen(asset.redirect_target_id)}>主入口：{asset.redirect_target_key}</Button>}/>}
    {Number(asset.redirect_count)>0 && <Card size="small" title={`跳转入口（${asset.redirect_count}）`}>
      <Paragraph type="secondary">以下入口的各后端均以 301 跳转到本主入口；原始观测、后端及人工归属记录分别保留。</Paragraph>
      <Table size="small" rowKey="id" dataSource={remote.data?.redirects || []} columns={[
        {title:'来源 URL',render:(_,r)=><Button type="link" onClick={()=>onOpen(r.id)}>{r.key}</Button>},
        {title:'状态',render:(_,r)=>display(backends(r).map(b=>b.status_code))},
        {title:'Location',render:(_,r)=>display(backends(r).map(b=>b.location))},
        {title:'后端 IP',render:(_,r)=>display(backends(r).map(b=>b.ip))},
        {title:'最近观测',dataIndex:'root_last_seen',render:date},
      ]} expandable={{expandedRowRender:r=><pre className="inventory-json">{json(backends(r))}</pre>}} pagination={{pageSize:5}} scroll={{x:'max-content'}}/>
      {Number(asset.redirect_count)>100 && <Text type="secondary">此处预览前 100 个入口，完整列表可勾选“包含跳转入口”查询。</Text>}
    </Card>}
    {asset.kind === 'web' && <Descriptions title="Web 应用" column={1} items={[
      {key: 'host', label: 'Host', children: data.host || '—'},
      {key: 'title', label: '页面标题', children: display(backends(asset).map(b => b.title))},
      {key: 'status', label: 'HTTP 状态', children: display(backends(asset).map(b => b.status_code))},
      {key: 'tech', label: '技术 / Web 服务', children: display(backends(asset).flatMap(b => [...(b.tech || []), b.webserver]))},
      {key: 'ips', label: '后端 IP', children: display(backends(asset).map(b => b.ip))},
    ]}/>}
    {asset.kind === 'certificate' && <Descriptions column={1} items={[
      {key: 'issuer', label: '签发者', children: data.issuer_dn || '—'}, {key: 'names', label: 'SAN', children: display(data.subject_an)},
      {key: 'from', label: '生效时间', children: date(data.not_before)}, {key: 'to', label: '到期时间', children: <CertificateExpiry value={data.not_after}/>},
    ]}/>}
    {['endpoint', 'service'].includes(asset.kind) && <Descriptions title="端口与服务" items={['name', 'product', 'version', 'tunnel', 'confidence'].map((f, i) => ({key: f, label: ['服务名称', '产品', '版本', '隧道协议', '识别置信度'][i], children: display(service(asset)[f])}))}/>}
    {[data.cloud_entry,...(asset.kind==='domain'?samples(asset,'dns').map(d=>d.data?.cloud_entry):[]),...(asset.kind==='web'?backends(asset).map(b=>b.cloud_entry):[])].filter(Boolean).filter((v,i,a)=>a.findIndex(x=>json(x)===json(v))===i).map((value,i)=><CloudEntryEvidence key={i} value={value}/>)}
    {data.entry_ip_policy?.host_only && <Alert type="info" message="云入口端点：此处为入口监听或前端响应，不代表后端源站服务。" description={`IP 端口策略：${data.entry_ip_policy.port_scan==='skip'?'跳过':'项目端口范围'}；Nmap 策略：${data.entry_ip_policy.service_scan==='skip'?'跳过':'探测'}。具体域名识别依据见关联 DNS 观测与任务证据。`}/>}
    <Collapse className="inventory-raw" items={[{key: 'data', label: '原始资产属性', children: <pre className="inventory-json">{json(data)}</pre>}]}/>
    <Button onClick={() => onOpenAsset(asset.id)}>查看项目级原始资产记录</Button>
  </>
  const observations = <><Table rowKey="id" size="small" dataSource={remote.data?.observations || []} columns={[{title: '观测时间', dataIndex: 'observed_at', render: date}, {title: '根域名', dataIndex: 'root_name'}, {title: '批次', dataIndex: 'scan_id'}, {title: '阶段', dataIndex: 'stage'}, {title: '来源', dataIndex: 'source'}]} expandable={{expandedRowRender: r => <><Space wrap>{(r.result?.commands || []).flatMap((cmd, i) => ['stdout', 'stderr'].filter(f => cmd[f]).map(f => <Button key={`${i}:${f}`} href={`/api/jobs/${r.job_id}/raw/${encodeURIComponent(cmd[f])}`}>{cmd.tool} {f === 'stdout' ? '原始输出' : '日志'}</Button>))}</Space><pre className="inventory-json">{json(r.data)}</pre></>}} pagination={false}/><Space className="inventory-pager"><Button disabled={!history.length} onClick={() => { setBefore(history[history.length - 1]); setHistory(v => v.slice(0, -1)) }}>上一页</Button><Button disabled={!remote.data?.has_more} onClick={() => { setHistory(v => [...v, before]); setBefore(remote.data.observations.at(-1).id) }}>下一页观测</Button></Space></>
  const tabs = asset ? [
    {key: 'overview', label: '概览', children: overview},
    ...(asset.kind === 'risk' ? [{key:'risk-review',label:'风险处置',children:<RiskReview asset={asset} request={request} onSaved={()=>{remote.reload();onChanged()}}/>}] : []),
    ...(asset.kind === 'domain' ? [{key: 'dns', label: 'DNS 记录'}] : []),
    ...(['domain', 'web'].includes(asset.kind) ? [{key: 'tls', label: 'TLS / HTTPS 配置'}] : []),
    ...(asset.kind === 'web' ? [{key: 'backends', label: `访问后端 (${backends(asset).length})`, children: <Table rowKey={(_, i) => i} dataSource={backends(asset)} columns={['ip', 'status_code', 'title', 'location', 'tech', 'webserver', 'cdn_name', ...(!root.id ? ['root_name'] : [])].map((f, i) => ({title: ['连接 IP', 'HTTP 状态', '标题', 'Location', '技术', 'Web 服务', 'CDN', '证据根域名'][i], dataIndex: f, render: display}))} scroll={{x: 'max-content'}} pagination={{pageSize: 10}}/>}] : []),
    ...(asset.kind === 'web' ? [{key: 'screenshots', label: '后端截图', children: <ScreenshotGallery root={root} asset={asset}/>}]: []),
    {key: 'links', label: '关联资产'}, {key: 'observations', label: '观测历史', children: observations},
    {key: 'review', label: '归属确认', children: <ReviewEditor key={asset.reviewed_at || 'new'} asset={asset} request={request} onSaved={() => { remote.reload(); onChanged() }}/>},
    {key: 'review-history', label: '归属修改历史', children: <ReviewHistory key={asset.reviewed_at || 'new'} root={root} asset={asset} request={request}/>},
    {key: 'activity', label: '资产状态', children: <InactiveEditor asset={asset} request={request} onSaved={() => {remote.reload(); onChanged()}}/>},
  ].filter(t=>asset.kind!=='risk'||!['review','review-history','activity'].includes(t.key)).map(t => ({...t, children: t.children || <RelatedTable key={t.key} root={root} asset={asset} kind={t.key === 'links' ? '' : t.key} request={request} onOpen={onOpen}/>})) : []
  return <Drawer open width="min(1080px, 94vw)" title="资产详情" onClose={onClose}><ErrorMessage remote={remote}/>{remote.loading ? <Spin/> : <Tabs activeKey={tab} onChange={setTab} items={tabs}/>}</Drawer>
}

function Changes({root, request, onOpen}) {
  const [category, setCategory] = useState(''), [kind, setKind] = useState(''), [before, setBefore] = useState(0), [history, setHistory] = useState([]), [event, setEvent] = useState(null)
  const remote = useRemote(request, inventoryActionURL(root, 'changes', {category, kind, before}))
  const change = setter => value => { setter(value); setBefore(0); setHistory([]) }
  return <><Space wrap className="inventory-toolbar"><Select aria-label="变化类别" value={category} onChange={change(setCategory)} options={[{value: '', label: '全部变化类别'}, ...Object.entries(categories).map(([value, label]) => ({value, label}))]}/><Select aria-label="变化资产类型" value={kind} onChange={change(setKind)} options={[{value: '', label: '全部类型'}, ...Object.entries(types).map(([value, label]) => ({value, label}))]}/></Space><ErrorMessage remote={remote}/><Table rowKey="id" size="small" loading={remote.loading} dataSource={remote.data?.rows || []} columns={[
    {title: '时间', dataIndex: 'created_at', render: date}, {title: '变化', dataIndex: 'category', render: v => <Tag color={v === 'new' ? 'green' : 'blue'}>{categories[v] || v}</Tag>},
    {title: '资产', render: (_, r) => <Button type="link" className="inventory-link" onClick={() => onOpen(r.asset_id)}>{r.key}</Button>}, ...(!root.id ? [{title: '项目', dataIndex: 'project_name'}, {title: '根域名', dataIndex: 'root_name'}] : []), {title: '扫描批次', dataIndex: 'scan_id'},
    {title: '证据', render: (_, r) => <Button type="link" onClick={() => setEvent(r)}>变化前后</Button>},
  ]} pagination={false} scroll={{x: 'max-content'}}/><Space className="inventory-pager"><Button disabled={!history.length} onClick={() => { setBefore(history.at(-1)); setHistory(v => v.slice(0, -1)) }}>上一页</Button><Button disabled={!remote.data?.has_more} onClick={() => { setHistory(v => [...v, before]); setBefore(remote.data.rows.at(-1).id) }}>下一页</Button></Space><Modal open={!!event} title="字段级变化证据" width={1100} footer={null} onCancel={() => setEvent(null)}><FieldDiff before={event?.before_data} after={event?.after_data}/></Modal></>
}

export default function RootInventory({root, request, kindNames, renderRelations, onOpenAsset, onSelectRoot}) {
  const [network, setNetwork] = useState(() => {try {const value=localStorage.getItem('easm.inventory.network');return ['all','external','internal','unknown'].includes(value)?value:'all'} catch {return 'all'}})
  const changeNetwork = value => {setNetwork(value);try {localStorage.setItem('easm.inventory.network',value)} catch {}}
  const summary = useRemote(request, inventoryURL(root, '', {view: 'summary', network}))
  const [tab, setTab] = useState('domain'), [selected, setSelected] = useState(null), [revision, setRevision] = useState(0)
  const [graphKind, setGraphKind] = useState('domain'), [query, setQuery] = useState('')
  const groups = summary.data?.groups || [], count = kind => Number(groups.find(g => g.kind === kind)?.total || 0)
  const latest = summary.data?.latest_scans?.[0]
  const changes = summary.data?.recent_changes || []
  const refresh = () => { summary.reload(); setRevision(n => n + 1) }
  const tabs = [...Object.entries(types).filter(([key]) => !root.id || !['dns', 'tls'].includes(key)).map(([key, label]) => ({key, label: <>{label} <span className="relations-tab-count">{count(key)}</span></>})), {key: 'relations', label: '关系'}, {key: 'changes', label: '变化记录'}]
  return <Card className="relations-workspace" title={<Space wrap><GlobalOutlined/>{root.name}{!root.enabled && <Tag>已禁用扫描</Tag>}</Space>} extra={<Button icon={<ReloadOutlined/>} onClick={refresh}>刷新</Button>}>
    <Text type="secondary">{summary.data?.root?.project_name || root.project_name} · {root.id ? '根域名发现证据' : '按项目内资产去重，包含未关联根域名的资产'}</Text><ErrorMessage remote={summary}/>
    <Space wrap className="inventory-toolbar"><Text>网络范围</Text><Select aria-label="网络范围筛选" style={{minWidth:150}} value={network} onChange={changeNetwork} options={[{value:'all',label:'全部网络'},{value:'external',label:'外网'},{value:'internal',label:'内网'},{value:'unknown',label:'未判定'}]}/><Text type="secondary">筛选分类资产及导出；选择会自动记住。内外网资产同时包含在两类中。</Text></Space>
    <Paragraph type="secondary">按已观测 IP 分类，不代表实时可达性或资产归属。内网含私有、共享地址（CGNAT）、回环和链路本地地址；保留地址及无 IP 证据归为未判定。</Paragraph>
    <div className="inventory-summary"><div><strong>{tabs.filter(t => types[t.key]).reduce((sum, t) => sum + count(t.key), 0)}</strong><span>个分类资产（端口/服务合并）</span></div><div><strong>{latest ? `#${latest.id}` : '—'}</strong><span>最近扫描 · {{succeeded: '成功', failed: '失败', running: '执行中', queued: '排队中', cancelled: '已取消'}[latest?.status] || latest?.status || '无扫描记录'}</span><small>{date(latest?.finished_at || latest?.created_at)}</small></div><div><strong>{changes.filter(e => e.category !== 'initial').reduce((sum, e) => sum + Number(e.total), 0)}</strong><span>近 7 天新增 / 变化 / 重现</span><small>{changes.map(e => `${categories[e.category]} ${e.total}`).join(' · ')}</small></div></div>
    <Tabs activeKey={tab} onChange={setTab} items={tabs.map(t => ({...t, children: t.key !== tab ? null : types[tab] ? <InventoryTable key={`${revision}:${tab}:${network}`} root={root} kind={tab} network={network} request={request} onOpen={setSelected} onSelectRoot={onSelectRoot}/> : tab === 'changes' ? <Changes key={revision} root={root} request={request} onOpen={setSelected}/> : !root.id ? <Empty description="从左侧选择一个根域名后展开关系树；也可打开资产详情查看关联证据。"/> : <>
      <Space wrap className="inventory-toolbar"><Select aria-label="关系入口类型" value={graphKind} onChange={v => { setGraphKind(v); setQuery('') }} options={Object.entries(kindNames).map(([value, label]) => ({value, label}))}/><Input.Search key={graphKind} allowClear maxLength={256} placeholder="搜索关系入口" onSearch={setQuery}/></Space>
      {renderRelations({kind: graphKind, query, revision, onOpen: setSelected})}
    </>}))}/>
    {selected && <AssetDetails key={`${root.id}:${selected}`} root={root} id={selected} request={request} onClose={() => setSelected(null)} onOpen={setSelected} onChanged={refresh} onOpenAsset={onOpenAsset} onSelectRoot={onSelectRoot}/>}
  </Card>
}
