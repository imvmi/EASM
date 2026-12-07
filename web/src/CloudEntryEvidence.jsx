import React from 'react'
import {Descriptions, Space, Table, Tag, Typography} from 'antd'

const types={cdn:'CDN',dns_dispatch:'DNS 调度',alb:'ALB',api_gateway:'API 网关',shared:'共享设施'}
export default function CloudEntryEvidence({value,decisions}) {
  if(decisions?.length) return <Table size="small" rowKey={(_,i)=>i} dataSource={decisions} pagination={{pageSize:5}} columns={[
    {title:'业务域名',dataIndex:'host'}, {title:'连接 IP',dataIndex:'ip'},
    {title:'有效 IP 端口策略',dataIndex:'effective_ip_port_scan',render:v=>v==='skip'?'跳过':'按项目范围'},
    {title:'有效 Nmap 策略',dataIndex:'effective_ip_service_scan',render:v=>v==='skip'?'跳过':'探测'},
  ]} expandable={{expandedRowRender:r=><CloudEntryEvidence value={r.assessment}/>}}/>
  if(!value?.matches?.length)return null
  return <section style={{margin:'12px 0'}}>
    <Space wrap>{[...new Set(value.matches.map(m=>m.type))].map(t=><Tag color="blue" key={t}>{types[t]||t}</Tag>)}<Typography.Text type="secondary">入口关联证据 · 不代表源站或 IP 所有权</Typography.Text></Space>
    <Descriptions size="small" column={2} items={[
      {key:'ports',label:'端口发现',children:value.port_scan==='skip'?'跳过':'按项目端口范围'},
      {key:'services',label:'Nmap',children:value.service_scan==='skip'?'跳过':'探测开放端口'},
      {key:'identity',label:'应用访问身份',children:value.host_only?'业务域名 Host / TLS SNI':'域名与 IP'},
      {key:'webports',label:'基础 / 补充端口',children:(value.web_ports||[]).join(', ')},
      {key:'paths',label:'Web 路径',children:(value.web_paths||[]).join(', ')},
    ]}/>
    <Table size="small" rowKey={(_,i)=>i} pagination={false} dataSource={value.matches} columns={[
      {title:'命中域名 / IP',dataIndex:'name',render:v=><span style={{wordBreak:'break-all'}}>{v}</span>},
      {title:'类型',dataIndex:'type',render:v=>types[v]||v},{title:'服务商',dataIndex:'provider'},
      {title:'规则 / 依据',render:(_,r)=><><div>{r.suffix}</div><Typography.Text type="secondary">{r.source}</Typography.Text></>},
    ]}/>
  </section>
}
