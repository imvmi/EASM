// JSON pointer paths distinguish missing values from explicit nulls. Arrays are
// compared by position; object key ordering alone never produces a change.
export function diffFields(before, after) {
  const rows = []
  const walk = (a, b, path, hasA = true, hasB = true) => {
    if (hasA && hasB && Object.is(a, b)) return
    const object = v => v !== null && typeof v === 'object'
    if (hasA && hasB && object(a) && object(b) && Array.isArray(a) === Array.isArray(b)) {
      for (const key of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) {
        walk(a[key], b[key], `${path}/${key.replaceAll('~', '~0').replaceAll('/', '~1')}`, Object.hasOwn(a, key), Object.hasOwn(b, key))
      }
      return
    }
    rows.push({path: path || '/', before: a, after: b, hasBefore: hasA, hasAfter: hasB, change: !hasA ? 'added' : !hasB ? 'removed' : 'changed'})
  }
  walk(before, after, '')
  return rows
}
