import assert from 'node:assert/strict'
import test from 'node:test'
import {layoutStages} from './task-graph.js'

const node = (id, position, status = 'pending') => ({id: `stage:${id}`, type: 'stage', data: {id, position, status}})
const edge = (from, to) => ({id: `${from}:${to}`, type: 'depends_on', source: `stage:${from}`, target: `stage:${to}`})

test('parallel branches and feedback use persisted topology; refresh keeps coordinates', () => {
  const nodes = [node(1,0),node(2,1),node(3,2),node(4,3),node(5,4),node(6,5)]
  const edges = [edge(1,3),edge(2,3),edge(3,4),edge(3,5),edge(5,6),edge(3,6),edge(100,3)]
  const graph = layoutStages(nodes,edges), byID = new Map(graph.nodes.map(n => [n.data.id,n]))
  assert.equal(byID.get(1).x,byID.get(2).x)
  assert.notEqual(byID.get(1).y,byID.get(2).y)
  assert.equal(byID.get(4).x,byID.get(5).x)
  assert.ok(byID.get(6).x > byID.get(5).x)
  assert.equal(graph.edges.length,6)
  const refreshed = layoutStages([...nodes].reverse().map(n => ({...n,data:{...n.data,status:'succeeded'}})),edges)
  assert.deepEqual(refreshed.nodes.map(({id,x,y})=>({id,x,y})),graph.nodes.map(({id,x,y})=>({id,x,y})))
})

test('cycles are reported instead of inventing dependencies', () => {
  assert.match(layoutStages([node(1,0),node(2,1)],[edge(1,2),edge(2,1)]).error,/循环/)
  assert.equal(layoutStages([],[]).nodes.length,0)
})
