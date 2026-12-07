// Stable layout depends only on topology and persisted positions, never status.
// Dependency edges point from prerequisite to dependent, matching scan scheduling.
export function layoutStages(nodes, edges) {
  const ordered = [...nodes].sort((a, b) => a.data.position - b.data.position || a.data.id - b.data.id)
  const ids = new Set(ordered.map(n => n.id)), ranks = new Map(), pending = new Set(ids)
  const links = edges.filter(e => e.type === 'depends_on' && ids.has(e.source) && ids.has(e.target))
  while (pending.size) {
    let changed = false
    for (const n of ordered) {
      if (!pending.has(n.id)) continue
      const parents = links.filter(e => e.target === n.id).map(e => e.source)
      if (parents.some(p => pending.has(p))) continue
      ranks.set(n.id, parents.length ? Math.max(...parents.map(p => ranks.get(p))) + 1 : 0)
      pending.delete(n.id); changed = true
    }
    if (!changed) return {nodes: [], edges: [], width: 0, height: 0, error: '阶段依赖存在循环，请检查批次数据'}
  }
  const groups = new Map()
  for (const n of ordered) {const rank = ranks.get(n.id); groups.set(rank, [...(groups.get(rank) || []), n])}
  const height = Math.max(1, ...[...groups.values()].map(g => g.length)) * 140 + 40
  const positioned = ordered.map(n => {
    const rank = ranks.get(n.id), group = groups.get(rank), index = group.indexOf(n)
    return {...n, x: 24 + rank * 250, y: (height - group.length * 140) / 2 + index * 140 + 15, width: 190, height: 108}
  })
  const byID = new Map(positioned.map(n => [n.id, n]))
  return {nodes: positioned, edges: links.map(e => {
    const a = byID.get(e.source), b = byID.get(e.target), x = a.x + a.width, y = a.y + a.height / 2, endY = b.y + b.height / 2
    return {...e, path: `M ${x} ${y} C ${x + 30} ${y}, ${b.x - 30} ${endY}, ${b.x} ${endY}`}
  }), width: positioned.length ? Math.max(...positioned.map(n => n.x + n.width)) + 24 : 0, height}
}

export const stageNames = {passive: '被动发现', bruteforce: '字典枚举', dns: 'DNS 解析', ports: '端口扫描', services: '服务识别', web: 'Web 探测', tls: 'TLS 探测', risk: 'DNS 与云入口风险检查'}
export const stageLabel = stage => `${stageNames[stage?.replace('-feedback', '')] || stage}${stage?.endsWith('-feedback') ? ' · 回流' : ''}`
export const stateNames = {pending: '待执行', queued: '排队中', running: '执行中', succeeded: '成功', failed: '失败', partial: '部分失败', cancelled: '已取消'}
export const waitNames = {dependencies: '等待前置阶段', retry_backoff: '等待重试时间', ready: '等待调度 / 资源准入'}
