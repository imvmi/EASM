export function inventoryURL(root, suffix = '', params = {}) {
  const base = root.id ? `/roots/${root.id}/inventory` : '/inventory'
  const query = new URLSearchParams({...(!root.id ? {project_id: root.project_id || 0} : {}), ...params})
  return `${base}${suffix}${query.size ? `?${query}` : ''}`
}

export function inventoryActionURL(root, action, params = {}) {
  if (!root.id) return inventoryURL(root, `/${action}`, params)
  const query = new URLSearchParams(params)
  return `/roots/${root.id}/${action}${query.size ? `?${query}` : ''}`
}
