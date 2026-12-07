import React, {useEffect, useRef, useState} from 'react'
import {Alert, Button, Card, Descriptions, Empty, Input, Pagination, Space, Spin, Tag, Tree, Typography} from 'antd'
import {ApartmentOutlined, FileProtectOutlined, GlobalOutlined, LinkOutlined} from '@ant-design/icons'
import dayjs from 'dayjs'
import './asset-relations.css'
import RootInventory from './RootInventory'
import {KnownDomainImport} from './KnownDomains'

const {Title, Text, Paragraph} = Typography
const identifiers = {
  risk: {label:'业务域名 / 风险',hint:'原业务域名关联的 DNS 与云入口风险，接管可行性独立核查',example:'www.example.com'},
  domain: {label: '域名', hint: '以完整域名为主标识', example: 'www.example.com'},
  ip: {label: 'IP 地址', hint: '以 IPv4 / IPv6 地址为主标识', example: '203.0.113.10'},
  service: {label: '服务端点', hint: '以 IP + 端口为主标识（当前为 TCP 服务），服务名称和版本为属性', example: '203.0.113.10:443'},
  web: {label: 'URL', hint: '以规范化 URL 为主标识，保留不同 Host 的上下文', example: 'https://www.example.com'},
  certificate: {label: 'SHA-256 指纹', hint: '以证书 SHA-256 指纹为主标识，同一证书可关联多个域名', example: '证书指纹或域名'},
  endpoint: {label: 'TCP 端点', hint: '以 IP + 端口为主标识', example: '203.0.113.10:443'},
  tls: {label: 'TLS 绑定', hint: '以 Host:端口@IP 为主标识，区分 SNI 和实际连接地址', example: 'www.example.com:443@203.0.113.10'},
  dns: {label: '查询域名', hint: '以查询域名为主标识，DNS 记录为其属性', example: 'www.example.com'},
  candidate: {label: '候选域名', hint: '以范围外候选域名为主标识', example: 'outside.test'},
}
const assetFields = {
  service: [['name', '服务名称'], ['product', '产品'], ['version', '版本'], ['tunnel', '隧道协议']],
  endpoint: [['transport', '传输协议'], ['cdn_name', 'CDN']],
  web: [['host', 'Host']],
  certificate: [['subject_cn', '证书主体'], ['issuer_dn', '签发者'], ['not_after', '到期时间']],
  tls: [['host', 'SNI / Host'], ['ip', '连接 IP'], ['port', '端口'], ['tls_version', 'TLS 版本']],
  candidate: [['reason', '候选原因']],
}
const relations = {
  has_risk: '关联风险', risk_evidence: '风险证据',
  dns_record: 'DNS 记录', resolves_to: '解析到', exposes: '暴露端口', runs: '运行服务',
  serves: '提供 Web', hosts_web: '承载 Web', tls_binding: 'TLS 绑定', presents: '使用证书', names: '证书声明域名',
}
const date = value => value ? dayjs(value).format('YYYY-MM-DD HH:mm:ss') : '—'
const params = values => new URLSearchParams(values).toString()

function useRemote(request, url) {
  const [state, setState] = useState({data: null, loading: true, error: ''})
  const [revision, setRevision] = useState(0)
  useEffect(() => {
    let active = true
    setState({data: null, loading: true, error: ''})
    request(url).then(data => { if (active) setState({data, loading: false, error: ''}) })
      .catch(e => { if (active) setState({data: null, loading: false, error: e.message}) })
    return () => { active = false }
  }, [request, url, revision])
  return {...state, reload: () => setRevision(n => n + 1)}
}

function replaceNode(nodes, key, update) {
  return nodes.map(node => node.key === key ? update(node) : node.children ? {...node, children: replaceNode(node.children, key, update)} : node)
}

// A path is an occurrence in the graph, not an asset ID. Shared assets can occur
// in multiple branches; only cycles in the current ancestry stop expansion.
function RelationTree({root, kind, count, query, request, kindNames, onOpenAsset}) {
  const [nodes, setNodes] = useState(() => {
    return [{key: 'entry', nodeType: 'group', label: query ? `${kindNames[kind]} · 搜索：${query}` : kindNames[kind],
      query: {kind, q: query}, path: [], trail: [root.name, kindNames[kind]]}]
  })
  const [selection, setSelection] = useState(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState({})
  const [expanded, setExpanded] = useState(['entry'])
  const mounted = useRef(true)
  const pending = useRef(new Map())
  const base = `/roots/${root.id}/asset-graph`

  useEffect(() => {
    mounted.current = true
    if (count !== 0 || query) load(nodes[0]).catch(() => {})
    return () => { mounted.current = false }
    // RootWorkspace remounts this component for a new root, type, search or refresh.
  }, [])

  async function load(node, cursor = 0) {
    if (node.nodeType === 'root' || node.isLeaf || (!cursor && node.children)) return
    const pendingKey = `${node.key}:${cursor}`
    if (pending.current.has(pendingKey)) return pending.current.get(pendingKey)
    const task = (async () => {
      setBusy(value => ({...value, [node.key]: true}))
      try {
        const result = await request(`${base}?${params({...node.query, cursor, limit: 100})}`)
        if (!mounted.current) return
        const children = result.rows.map(row => {
          const cycle = node.path.includes(row.id)
          const depthLimit = node.path.length >= 12
          return {
            key: `${node.key}/${row.relation_id ? 'edge' : 'asset'}:${row.relation_id || row.id}`,
            nodeType: 'asset', asset: row, label: row.key, query: {asset_id: row.id},
            path: [...node.path, row.id], trail: [...node.trail, row.key], cycle, depthLimit,
            isLeaf: !row.has_children || cycle || depthLimit,
          }
        })
        if (result.has_more) children.push({key: `${node.key}/more`, nodeType: 'more', parent: node, cursor: result.next_cursor, isLeaf: true, selectable: false})
        if (!cursor && !children.length) children.push({key: `${node.key}/empty`, nodeType: 'empty', label: '没有匹配的资产或关联', isLeaf: true, selectable: false})
        setNodes(value => replaceNode(value, node.key, current => ({...current,
          children: cursor ? [...(current.children || []).filter(n => n.nodeType !== 'more'), ...children] : children,
          isLeaf: !cursor && children.length === 0,
        })))
        setError('')
      } catch (e) {
        if (mounted.current) setError(e.message)
        throw e
      } finally {
        pending.current.delete(pendingKey)
        if (mounted.current) setBusy(value => ({...value, [node.key]: false}))
      }
    })()
    pending.current.set(pendingKey, task)
    return task
  }

  const asset = selection?.asset
  return <div className="relations-explorer">
    <div className="relations-tree-pane">
      {error && <Alert type="error" showIcon message={error} description="可重新展开节点或点击加载更多重试。" action={<Button size="small" onClick={() => load(nodes[0]).catch(() => {})}>重试入口</Button>} closable onClose={() => setError('')}/>}
      <div className="relations-tree-hint"><ApartmentOutlined/> 展开节点查看关联，点击资产查看路径与证据</div>
      {count === 0 && !query ? <Empty description={`这个根域名尚无${kindNames[kind]}发现记录`}/> :
        <Tree showLine={{showLeafIcon: false}} blockNode height={560} treeData={nodes}
          expandedKeys={expanded} onExpand={keys => setExpanded(keys)} autoExpandParent={false} loadData={load}
          onSelect={(_, info) => { if (info.node.asset) setSelection(info.node) }}
          titleRender={node => node.nodeType === 'more' ?
            <Button type="link" size="small" loading={busy[node.parent.key]} onClick={e => { e.stopPropagation(); load(node.parent, node.cursor).catch(() => {}) }}>加载更多关联</Button> :
            <span className="relations-node">
              {node.nodeType === 'root' && <GlobalOutlined/>}
              {node.asset?.relation_type && <span className="relations-edge">{relations[node.asset.relation_type] || node.asset.relation_type} →</span>}
              {node.asset && <Tag>{kindNames[node.asset.kind] || node.asset.kind}</Tag>}
              <span className="relations-node-label" title={node.label}>{node.label}</span>
              {Number(node.asset?.root_count) > 1 && <Tag color="blue">跨 {node.asset.root_count} 个根域名</Tag>}
              {node.asset?.inactive && <Tag>已标记失活</Tag>}
              {node.cycle && <Tag color="purple">路径引用</Tag>}
              {node.depthLimit && !node.cycle && <Tag>深层关联</Tag>}
            </span>}/>
      }
    </div>
    <aside className="relations-evidence">
      <Title level={5}><FileProtectOutlined/> 关联证据</Title>
      {asset ? <>
        <Tag color="blue">{kindNames[asset.kind] || asset.kind}</Tag>
        <div className="relations-key-label">{identifiers[asset.kind]?.label || '资产标识'}</div>
        <Paragraph className="relations-asset-name" copyable>{asset.key}</Paragraph>
        <div className="relations-path">{selection.trail.map((label, index) => <React.Fragment key={index}>{index > 0 && <span> → </span>}<span>{label}</span></React.Fragment>)}</div>
        <Descriptions column={1} size="small" items={[
          {key: 'root', label: '发现根域名', children: root.name},
          ...(assetFields[asset.kind] || []).filter(([field]) => asset.data?.[field] !== undefined && asset.data[field] !== null && asset.data[field] !== '').map(([field, label]) => ({key: `data:${field}`, label, children: String(asset.data[field])})),
          ...(asset.kind === 'web' && Array.isArray(asset.data?.backends) ? [{key: 'backends', label: '后端数量', children: asset.data.backends.length}] : []),
          {key: 'edge', label: '关联依据', children: asset.relation_type ? relations[asset.relation_type] || asset.relation_type : '该根域名的发现记录 / 关系端点'},
          {key: 'shared', label: '关联根域名', children: `${asset.root_count} 个（同项目累计）`},
          {key: 'first', label: '资产首次发现', children: date(asset.first_seen)},
          {key: 'last', label: '资产最近发现', children: date(asset.last_seen)},
          ...(asset.relation_id ? [
            {key: 'seen', label: '关系最近观测', children: date(asset.relation_last_seen)},
            {key: 'scan', label: '关系最近批次', children: `#${asset.scan_id}`},
          ] : []),
        ]}/>
        {selection.cycle && <Paragraph type="secondary">该资产已在当前路径出现。此处展示关系引用，避免循环展开。</Paragraph>}
        {selection.depthLimit && !selection.cycle && <Paragraph type="secondary">已达到单条路径的展示深度，可通过资产详情继续查看关联。</Paragraph>}
        <Button type="primary" icon={<LinkOutlined/>} onClick={() => onOpenAsset(asset.id)}>查看资产详情与观测历史</Button>
      </> : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="选择一个资产，查看它与根域名的关联路径"/>}
    </aside>
  </div>
}

function RootWorkspace({root, request, kindNames, onOpenAsset, onSelectRoot}) {
  return <RootInventory root={root} request={request} kindNames={kindNames} onOpenAsset={onOpenAsset} onSelectRoot={onSelectRoot}
    renderRelations={({kind, query, revision, onOpen}) => <RelationTree key={`${revision}:${kind}:${query}`} root={root} kind={kind} query={query} request={request} kindNames={kindNames} onOpenAsset={onOpen}/>}/>
}

export default function AssetRelations({project, request, kindNames, onOpenAsset}) {
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState(null)
  const [importing,setImporting] = useState(false)
  const roots = useRemote(request, `/asset-roots?${params({project_id: project, q: query, page, size: 20})}`)
  const activeRoot = selected || {id: 0, name: '全部根域名', enabled: true, project_id: project, project_name: project ? '当前项目' : '全部项目'}
  return <>
    <div className="page-heading"><div><Title level={3}>资产</Title><Text type="secondary">统一查询全部资产，按根域名追踪发现证据</Text></div><Space><Tag icon={<ApartmentOutlined/>} color="blue">{activeRoot.id ? '根域名视角' : '全部资产视角'}</Tag><Button type="primary" onClick={()=>setImporting(true)}>导入已知域名</Button></Space></div>
    {importing&&<KnownDomainImport key={`${project}:${activeRoot.id}`} request={request} projectID={activeRoot.project_id} root={activeRoot.id?activeRoot:null} onClose={()=>setImporting(false)}/>}
    <Alert className="relations-note" type="info" showIcon message="按真实发现关系展开；共享资产可出现在多个分支。这里展示累计历史证据，不代表当前实时拓扑或独占归属。"/>
    <div className="relations-layout">
      <Card className="relations-roots" title="根域名" size="small">
        <nav aria-label="全部资产范围" className="relations-root-list"><button type="button" className={!activeRoot.id ? 'selected' : ''} aria-pressed={!activeRoot.id} onClick={() => setSelected(null)}><span><GlobalOutlined/> 全部根域名</span><small>按项目内资产去重 · 含未关联资产</small></button></nav>
        <Input.Search allowClear placeholder="搜索根域名" maxLength={256} onSearch={value => { setQuery(value.trim()); setPage(1); setSelected(null) }}/>
        {roots.error && <Alert type="error" showIcon message={roots.error} action={<Button size="small" onClick={roots.reload}>重试</Button>}/>}
        {roots.loading ? <div className="relations-loading"><Spin/></div> : <>
          <nav aria-label="选择发现根域名" className="relations-root-list">{(roots.data || []).map(root =>
            <button type="button" key={root.id} className={activeRoot?.id === root.id ? 'selected' : ''} aria-pressed={activeRoot?.id === root.id} onClick={() => setSelected(root)}>
              <span><GlobalOutlined/> {root.name}</span><small>{root.project_name}{!root.enabled && ' · 已禁用'}</small>
            </button>)}</nav>
          {!roots.data?.length && <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="没有匹配的根域名"/>}
          {Number(roots.data?.[0]?.total) > 20 && <Pagination size="small" simple current={page} pageSize={20} total={Number(roots.data[0].total)} onChange={setPage} showSizeChanger={false}/>}
        </>}
      </Card>
      <RootWorkspace key={`${project}:${activeRoot.id}`} root={activeRoot} request={request} kindNames={kindNames} onOpenAsset={onOpenAsset} onSelectRoot={setSelected}/>
    </div>
  </>
}
