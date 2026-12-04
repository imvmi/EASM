import test from 'node:test'
import assert from 'node:assert/strict'
import {diffFields} from './asset-diff.js'

test('JSON changes preserve null, missing, primitive types and escaped paths', () => {
  const rows = diffFields({'a/b': null, gone: true, status: 200}, {'a/b': '', added: null, status: '200'})
  assert.deepEqual(rows.map(r => [r.path, r.change]), [['/a~1b','changed'],['/added','added'],['/gone','removed'],['/status','changed']])
  assert.equal(rows[1].hasBefore, false)
  assert.equal(rows[1].after, null)
  assert.equal(rows[3].before, 200)
  assert.equal(rows[3].after, '200')
})

test('nested backend fields are highlighted and key ordering is ignored', () => {
  assert.deepEqual(diffFields({a: 1, b: {x: 2}}, {b: {x: 2}, a: 1}), [])
  const rows = diffFields({backends: [{ip: '1.1.1.1', status_code: 200}]}, {backends: [{ip: '1.1.1.1', status_code: 503}]})
  assert.equal(rows.length, 1)
  assert.equal(rows[0].path, '/backends/0/status_code')
})
