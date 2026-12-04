import React from 'react'
import {Descriptions, Typography} from 'antd'

const labels = [
  ['dependency_wait_seconds', '等待前置阶段'],
  ['queue_wait_seconds', '就绪后排队'],
  ['scan_seconds', '扫描执行（墙钟）'],
  ['tool_seconds', '工具耗时累计'],
  ['slot_wait_seconds', '进程配额等待累计'],
  ['ingest_prepare_seconds', '入库准备（锁外）'],
  ['ingest_lock_wait_seconds', '入库项目锁等待'],
  ['ingest_seconds', '入库写入'],
  ['probe_task_wait_seconds', '探测任务协调等待'],
]

export default function StageTimings({result}) {
  const timings = result?.timings
  if (!timings) return null
  const items = labels.map(([key, label]) => ({
    key, label,
    children: Number.isFinite(timings[key] ?? result[key]) ? `${(timings[key] ?? result[key]).toFixed(3)} 秒` : '—',
  }))
  if (result.subtasks_total !== undefined) {
    items.push({key: 'subtasks', label: '已启动 / 计划子任务', children: `${result.subtasks_started} / ${result.subtasks_total}`})
  }
  if (result.probe_tasks_executed !== undefined || result.probe_tasks_reused !== undefined) {
    items.push({key:'checkpoints',label:'执行 / 复用探测任务',children:`${result.probe_tasks_executed||0} / ${result.probe_tasks_reused||0}`})
  }
  return <div style={{margin: '12px 0'}}>
    <Descriptions title={`最近提交的耗时${result.attempt ? ` · 尝试 ${result.attempt}` : ''}`} size="small" column={3} items={items}/>
    <Typography.Text type="secondary">工具耗时与配额等待为并行子任务累计值，可能超过扫描墙钟耗时，不能直接相加。入库写入不含最终状态更新及事务提交。</Typography.Text>
  </div>
}
