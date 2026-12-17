import React, {useState, useEffect, useCallback} from 'react'
import {createRoot} from 'react-dom/client'
import {App, Alert, Button, Card, Col, ConfigProvider, DatePicker, Descriptions, Drawer, Empty, Form, Input, InputNumber, Layout, Menu, Modal, Popconfirm, Progress, Row, Select, Space, Spin, Statistic, Switch, Table, Tabs, Tag, Typography, Upload} from 'antd'
import zhCN from 'antd/locale/zh_CN'
import {RadarChartOutlined, AppstoreOutlined, ApartmentOutlined, GlobalOutlined, DeploymentUnitOutlined, ScheduleOutlined, SettingOutlined, LogoutOutlined, PlusOutlined, ReloadOutlined, DownloadOutlined, SearchOutlined, UploadOutlined} from '@ant-design/icons'
import dayjs from 'dayjs'
import 'dayjs/locale/zh-cn'
import 'antd/dist/reset.css'
import './style.css'
import StageTimings from './StageTimings'
import AssetRelations from './AssetRelations'
import ExecutionResources from './ExecutionResources'
import CDNSettings from './CDNSettings'
import TaskGraph from './TaskGraph'
import {KnownDomainsManager} from './KnownDomains'

dayjs.locale('zh-cn')
const {Title, Text, Paragraph}=Typography
const kindNames={domain:'域名',ip:'IP',dns:'DNS 记录',endpoint:'TCP 端点',service:'服务',web:'Web 端点',certificate:'证书',tls:'TLS 绑定',candidate:'关联候选',risk:'DNS / 云入口风险'}
const categoryNames={initial:'初始发现',new:'新增',changed:'变化',reappeared:'重新出现'}
const statusNames={pending:'待执行',queued:'排队中',running:'执行中',succeeded:'成功',failed:'失败',partial:'部分失败',cancelled:'已取消'}
const statusColors={succeeded:'green',running:'blue',failed:'red',partial:'orange',cancelled:'default',pending:'default',queued:'cyan'}
const stages={passive:'被动发现',bruteforce:'字典枚举',dns:'DNS 解析',ports:'端口扫描',services:'服务识别',web:'Web 探测',tls:'证书采集',risk:'DNS 与云入口风险检查'}
const defaultPolicy={schedule:'daily',timezone:'Asia/Shanghai',hour:2,ports:'top1000',port_scan_mode:'auto',port_rate:1000,port_concurrency:500,dictionary_id:0,rate:100,concurrency:20,service_parallelism:2,tls_parallelism:4,timeout_minutes:120,retries:2,max_candidates:100000,allow_private:false,ipv6:false,retention_days:30}
const time=v=>v?dayjs(v).format('YYYY-MM-DD HH:mm:ss'):'—'
const qs=o=>new URLSearchParams(Object.fromEntries(Object.entries(o).filter(([,v])=>v!==undefined&&v!==null&&v!==''))).toString()
async function request(path,method='GET',body){
  const res=await fetch('/api'+path,{method,credentials:'same-origin',headers:{'Content-Type':'application/json','X-EASM-Request':'1'},body:body===undefined?undefined:JSON.stringify(body)})
  const data=await res.json()
  if(!res.ok){if(res.status===401&&path!=='/login')window.dispatchEvent(new Event('easm-unauthorized'));throw new Error(data.error||`HTTP ${res.status}`)}
  return data
}
function useAction(){const {message}=App.useApp();return async(fn,success)=>{try{const result=await fn();if(success)message.success(success);return result}catch(e){message.error(e.message);return null}}}
function useList(path,params={},poll=0,enabled=true){
  const [rows,setRows]=useState([]),[loading,setLoading]=useState(false),[error,setError]=useState('')
  const url=path+'?'+qs(params)
  const reload=useCallback(async()=>{setLoading(true);try{setRows(await request(url));setError('')}catch(e){setError(e.message)}finally{setLoading(false)}},[url])
  useEffect(()=>{if(!enabled)return;reload();if(poll){const t=setInterval(reload,poll);return()=>clearInterval(t)}},[reload,poll,enabled])
  return {rows,loading,error,reload}
}
function Json({value}){return <pre className="json">{JSON.stringify(value,null,2)}</pre>}
function Status({value}){return <Tag color={statusColors[value]}>{statusNames[value]||value}</Tag>}
function ErrorBox({error}){return error?<Alert type="error" showIcon message={error} style={{marginBottom:16}}/>:null}
function DataTable({rows,loading,columns,page,setPage,size=50,...props}){return <Table rowKey="id" size="middle" loading={loading} dataSource={rows} columns={columns} scroll={{x:800}} pagination={setPage?{current:page,pageSize:size,total:Number(rows[0]?.total||0),showSizeChanger:false,onChange:setPage,showTotal:n=>`共 ${n} 条`}: {pageSize:20,showSizeChanger:false}} {...props}/>}

function Login({onLogin}){
  const action=useAction(),[busy,setBusy]=useState(false),[setup,setSetup]=useState(null),[error,setError]=useState('')
  useEffect(()=>{request('/setup').then(v=>setSetup(v.required)).catch(e=>setError(e.message))},[])
  const submit=async values=>{
    setBusy(true)
    const credentials={username:values.username,password:values.password}
    const u=await action(async()=>{
      if(setup){await request('/setup','POST',credentials);setSetup(false)}
      return request('/login','POST',credentials)
    })
    setBusy(false)
    if(u)onLogin(u)
  }
  return <div className="login"><div className="login-brand"><RadarChartOutlined/><Title>EASM</Title><Paragraph>从根域名出发，持续发现外部资产。</Paragraph></div><Card title={setup?'首次启动 · 创建管理员':'登录管理控制台'} className="login-card"><ErrorBox error={error}/>{setup===null?!error&&<Spin/>:<Form layout="vertical" onFinish={submit} initialValues={setup?{username:'admin'}:{}}>{setup&&<Paragraph type="secondary">设置管理账号后即可创建项目并开始扫描。</Paragraph>}<Form.Item name="username" label="用户名" rules={[{required:true}]}><Input autoComplete="username" autoFocus/></Form.Item><Form.Item name="password" label="密码" rules={setup?[{required:true},{min:12,message:'密码至少 12 个字符'}]:[{required:true}]}><Input.Password autoComplete={setup?'new-password':'current-password'}/></Form.Item>{setup&&<Form.Item name="confirm" label="确认密码" dependencies={['password']} rules={[{required:true},({getFieldValue})=>({validator:(_,value)=>value===getFieldValue('password')?Promise.resolve():Promise.reject(new Error('两次密码不一致'))})]}><Input.Password autoComplete="new-password"/></Form.Item>}<Button type="primary" htmlType="submit" block loading={busy}>{setup?'创建管理员并进入':'登录'}</Button></Form>}</Card></div>
}
function AssetDrawer({id,onClose}){
 const [data,setData]=useState(null),[error,setError]=useState(''),[reason,setReason]=useState(''),action=useAction()
 useEffect(()=>{if(id){setData(null);setError('');request('/assets/'+id).then(setData).catch(e=>setError(e.message))}},[id])
 return <Drawer open={!!id} width={900} title="资产详情与发现证据" onClose={onClose}><ErrorBox error={error}/>{data?<><Title level={4} style={{wordBreak:'break-all'}}>{data.asset.key}</Title><Space><Tag>{kindNames[data.asset.kind]}</Tag><Text type="secondary">首次发现 {time(data.asset.first_seen)}</Text></Space><Tabs items={[
 {key:'data',label:'最新信息',children:<><Tag color={data.asset.inactive?'default':'green'}>{data.asset.inactive?'已人工标记失活':'已观测'}</Tag>{!data.asset.inactive&&<Space.Compact style={{display:'flex',margin:'12px 0'}}><Input value={reason} onChange={e=>setReason(e.target.value)} placeholder="核查后填写失活依据；再次观测会标记重新出现"/><Button disabled={reason.trim().length<3} onClick={async()=>{const result=await action(()=>request('/assets/'+data.asset.id+'/inactive','PUT',{reason}),'失活标记已保存');if(result){setData({...data,asset:{...data.asset,inactive:true}});setReason('')}}}>标记失活</Button></Space.Compact>}<Json value={data.asset}/></>},
 {key:'relations',label:`关联关系（最近 ${data.relations.length} 条）`,children:<Table rowKey="id" dataSource={data.relations} columns={[{title:'来源',dataIndex:'from_key',render:(v,r)=><Button type="link" onClick={()=>{request('/assets/'+r.from_asset).then(setData).catch(e=>setError(e.message))}}>{v}</Button>},{title:'关系',dataIndex:'type'},{title:'目标',dataIndex:'to_key'},{title:'最近观测',dataIndex:'last_seen',render:time}]} scroll={{x:700}}/>},
 {key:'history',label:`观测历史（最近 ${data.observations.length} 条）`,children:<Table rowKey="id" dataSource={data.observations} columns={[{title:'批次',dataIndex:'scan_id'},{title:'根域名',dataIndex:'root'},{title:'来源',dataIndex:'source'},{title:'时间',dataIndex:'observed_at',render:time}]} expandable={{expandedRowRender:r=><Json value={r.data}/>}}/>}
 ]}/></>:!error&&<Spin/>}</Drawer>
}
function Discovery({project}){
 const [category,setCategory]=useState('new'),[kind,setKind]=useState(''),[date,setDate]=useState(null),[zone,setZone]=useState('Asia/Shanghai'),[scan,setScan]=useState(null),[page,setPage]=useState(1),[asset,setAsset]=useState(null),[summary,setSummary]=useState({assets:[],events_24h:[]})
 const params={project_id:project,category,kind,date:date?.format('YYYY-MM-DD'),timezone:zone,scan_id:scan,page}
 const list=useList('/events',params,15000)
 useEffect(()=>{request('/summary?'+qs({project_id:project})).then(setSummary).catch(()=>{})},[project,list.rows])
 const count=k=>summary.events_24h.find(x=>x.category===k)?.count||0
 const assetCount=k=>summary.assets.find(x=>x.kind===k)?.count||0
  return <><div className="page-heading"><div><Title level={3}>动态</Title><Text type="secondary">持续跟踪新域名、新服务与暴露面的变化</Text></div><Tag color="blue">15 秒自动刷新</Tag></div>
 <Row gutter={[16,16]} className="stats">{[['近 24 小时新增',count('new')],['近 24 小时变化',count('changed')],['域名总数',assetCount('domain')],['网络端点',assetCount('endpoint')]].map(([title,value])=><Col xs={12} lg={6} key={title}><Card><Statistic title={title} value={value}/></Card></Col>)}</Row>
 <Card><div className="toolbar"><Space wrap><Select value={category} onChange={v=>{setCategory(v);setPage(1)}} style={{width:140}} options={[{value:'',label:'全部动态'},...Object.entries(categoryNames).map(([value,label])=>({value,label}))]}/><Select value={kind} onChange={v=>{setKind(v);setPage(1)}} style={{width:140}} options={[{value:'',label:'全部资产类型'},...Object.entries(kindNames).map(([value,label])=>({value,label}))]}/><DatePicker value={date} onChange={v=>{setDate(v);setPage(1)}} placeholder="全部日期"/><Select value={zone} onChange={v=>{setZone(v);setPage(1)}} options={['Asia/Shanghai','UTC','America/New_York','Europe/London'].map(value=>({value,label:value}))} style={{width:170}}/><InputNumber value={scan} placeholder="扫描批次 ID" min={1} onChange={v=>{setScan(v);setPage(1)}}/></Space><Space><Button icon={<ReloadOutlined/>} onClick={list.reload}/><Button icon={<DownloadOutlined/>} href={'/api/events?'+qs({...params,export:'csv'})}>导出</Button></Space></div>
 <Alert type="info" showIcon message="首次扫描展示为「初始发现」。后续新增与历史资产库比较；一次未发现不会自动判定下线。" style={{marginBottom:16}}/><ErrorBox error={list.error}/>
 <DataTable {...list} page={page} setPage={setPage} columns={[{title:'类型',dataIndex:'category',width:110,render:v=><Tag color={v==='new'?'green':v==='initial'?'blue':'orange'}>{categoryNames[v]}</Tag>},{title:'资产',dataIndex:'key',render:(v,r)=><><Button className="asset-link" type="link" onClick={()=>setAsset(r.asset_id)}>{v}</Button><div><Text type="secondary">{kindNames[r.kind]}</Text></div></>},{title:'根域名',dataIndex:'root'},{title:'扫描批次',dataIndex:'scan_id',render:v=>`#${v}`},{title:'发现时间（浏览器本地）',dataIndex:'created_at',render:time}]} expandable={{expandedRowRender:r=><Row gutter={16}><Col span={12}><Text type="secondary">变化前</Text><Json value={r.before_data}/></Col><Col span={12}><Text type="secondary">当前观测</Text><Json value={r.after_data}/></Col></Row>}}/>
 </Card><AssetDrawer id={asset} onClose={()=>setAsset(null)}/></>
}
function Relations({project}){
 const [asset,setAsset]=useState(null)
 return <><AssetRelations project={project} request={request} kindNames={kindNames} onOpenAsset={setAsset}/><AssetDrawer id={asset} onClose={()=>setAsset(null)}/></>
}
function PolicyFields({dictionaries,isAdmin}){
  return <><Row gutter={16}><Col span={12}><Form.Item name={['policy','schedule']} label="扫描频率"><Select options={[{value:'daily',label:'每日'},{value:'weekly',label:'每周一'},{value:'manual',label:'仅手动'}]}/></Form.Item></Col><Col span={12}><Form.Item name={['policy','ports']} label="TCP 端口范围"><Select options={[{value:'top1000',label:'默认 Top 1000 TCP'},{value:'all',label:'全部 TCP（1–65535）'},{value:'custom',label:'自定义端口'}]}/></Form.Item></Col></Row>
  <Form.Item noStyle shouldUpdate={(a,b)=>a.policy?.ports!==b.policy?.ports}>{({getFieldValue})=>getFieldValue(['policy','ports'])==='custom'&&<Form.Item name={['policy','custom_ports']} label="自定义 TCP 端口" rules={[{required:true,whitespace:true,message:'请输入端口或端口范围'}]} extra="支持逗号、空格或换行分隔，以及连续范围；自动去重。端口范围 1–65535。"><Input.TextArea rows={3} maxLength={65536} placeholder="80,443,8080-8090,8443"/></Form.Item>}</Form.Item>
  <Form.Item name={['policy','resolvers']} label="项目 DNS 解析器" extra="每行一个 IP 或 IP:port，IPv6 端口格式为 [地址]:端口，最多 32 个。留空继承「数据源」默认解析器；创建扫描时保存快照，重试沿用。"><Input.TextArea rows={3} placeholder="留空继承默认值；也可填写 1.1.1.1 或 223.5.5.5:53"/></Form.Item>
  <Form.Item name={['policy','port_scan_mode']} label="端口扫描方式" extra="自动：全端口优先 SYN；Top 1000 和自定义端口使用 Connect。自动模式在平台不支持或权限不足时回退，并记录原因。原生 SYN 支持 Linux IPv4，需要 CAP_NET_RAW。"><Select options={[{value:'auto',label:'自动（全端口优先 SYN）'},{value:'syn',label:'SYN（原生）'},{value:'connect',label:'TCP Connect（NetProbe）'}]}/></Form.Item>
  <Row gutter={16}><Col span={12}><Form.Item name={['policy','port_rate']} label="端口扫描速率（每进程 / 秒）"><InputNumber min={1} max={10000} style={{width:'100%'}}/></Form.Item></Col><Col span={12}><Form.Item name={['policy','port_concurrency']} label="单次端口扫描申请并发" extra="所有项目、所有 Worker 的端口发现任务共享 2000 总额度，实际分配可能少于申请值；此值不是每秒速率。"><InputNumber min={1} max={2000} style={{width:'100%'}}/></Form.Item></Col></Row>
 <Row gutter={16}><Col span={12}><Form.Item name={['policy','timezone']} label="调度时区" rules={[{required:true}]}><Select showSearch options={['Asia/Shanghai','UTC','America/New_York','Europe/London'].map(value=>({value,label:value}))}/></Form.Item></Col><Col span={12}><Form.Item name={['policy','hour']} label="执行小时（当地时间）"><InputNumber min={0} max={23}/></Form.Item></Col></Row>
 <Form.Item name={['policy','dictionary_id']} label="主动枚举字典"><Select options={dictionaries.map(d=>({value:d.id,label:`${d.name} · ${d.metadata.valid} 条`}))}/></Form.Item>
  <Row gutter={16}>{[['rate','阶段探测速率预算',1,10000],['concurrency','阶段探测并发预算',1,200],['service_parallelism','服务识别子任务并行数',1,16],['tls_parallelism','TLS 子任务并行数',1,32],['timeout_minutes','阶段超时（分钟）',1,1440],['retries','失败重试次数',0,5],['max_candidates','阶段候选上限',100,1000000],['retention_days','原始结果保留（天）',1,3650]].map(([key,label,min,max])=><Col span={12} key={key}><Form.Item name={['policy',key]} label={label}><InputNumber min={min} max={max} style={{width:'100%'}}/></Form.Item></Col>)}</Row>
  <Space size={32} wrap><Form.Item name={['policy','ipv6']} label="启用 IPv6 探测" valuePropName="checked"><Switch/></Form.Item><Form.Item name={['policy','allow_private']} label="允许私网地址" valuePropName="checked"><Switch disabled={!isAdmin}/></Form.Item><Form.Item name={['policy','screenshots']} label="启用 Web 后端截图" valuePropName="checked"><Switch/></Form.Item></Space><Alert type="info" message="策略修改仅影响后续扫描；已创建批次保留策略快照。截图按后端采集，每次最多 30 秒，浏览器并发由「执行资源」控制，图片按原始结果保留天数清理。"/>
 </>
}
function Projects({projects,reload,user}){
 const action=useAction(),[editing,setEditing]=useState(null),[rootProject,setRootProject]=useState(null),[rootText,setRootText]=useState(''),[form]=Form.useForm()
 const dicts=useList('/dictionaries'),roots=useList(rootProject?`/projects/${rootProject.id}/roots`:'/projects/0/roots')
  function edit(p){setEditing(p||{});form.resetFields();form.setFieldsValue(p?{name:p.name,policy:{...p.policy,resolvers:(p.policy.resolvers||[]).join('\n'),custom_ports:p.policy.custom_ports||'',port_scan_mode:p.policy.port_scan_mode||'auto',port_rate:p.policy.port_rate||(p.policy.ports==='all'?1000:p.policy.rate),port_concurrency:p.policy.port_concurrency||500}}:{name:'',policy:{...defaultPolicy,resolvers:'',custom_ports:'',dictionary_id:dicts.rows[0]?.id||0}})}
 async function save(v){const payload={...v,policy:{...v.policy,resolvers:(v.policy.resolvers||'').split(/[\s,]+/).filter(Boolean)}};const result=await action(()=>request(editing.id?'/projects/'+editing.id:'/projects',editing.id?'PUT':'POST',payload),'项目已保存');if(result){setEditing(null);reload()}}
  return <><div className="page-heading"><div><Title level={4}>项目</Title><Text type="secondary">管理根域名、扫描策略及周期任务</Text></div><Button type="primary" icon={<PlusOutlined/>} onClick={()=>edit(null)}>新建项目</Button></div><Row gutter={[16,16]}>{projects.map(p=><Col xs={24} xl={12} key={p.id}><Card title={p.name} extra={<Button type="link" onClick={()=>edit(p)}>编辑策略</Button>}><Row gutter={16}><Col span={8}><Statistic title="启用根域名" value={p.root_count}/></Col><Col span={8}><Statistic title="资产" value={p.asset_count}/></Col><Col span={8}><Text type="secondary">扫描频率</Text><div className="policy-value">{{daily:'每日',weekly:'每周',manual:'手动'}[p.policy.schedule]}</div></Col></Row><Paragraph type="secondary" style={{marginTop:20}}>下次执行：{time(p.next_run)} · 调度时区 {p.policy.timezone}</Paragraph><Space><Tag>{{all:'全 TCP 端口',custom:'自定义 TCP 端口',top1000:'Top 1000 TCP'}[p.policy.ports]}</Tag><Button onClick={()=>setRootProject(p)}>管理根域名</Button><Button type="primary" onClick={()=>action(()=>request(`/projects/${p.id}/scans`,'POST'),'扫描已创建')}>立即扫描</Button></Space></Card></Col>)}</Row>{!projects.length&&<Card><Empty description="创建第一个项目，然后导入根域名开始发现"/></Card>}
 <Modal title={editing?.id?'编辑项目与策略':'新建项目'} open={!!editing} width={700} onCancel={()=>setEditing(null)} onOk={()=>form.submit()} destroyOnClose><Form form={form} layout="vertical" onFinish={save}><Form.Item name="name" label="项目名称" rules={[{required:true,max:200}]}><Input/></Form.Item><PolicyFields dictionaries={dicts.rows} isAdmin={user.role==='admin'}/></Form></Modal>
  <Drawer title={`${rootProject?.name||''} · 检测范围`} width={1050} open={!!rootProject} onClose={()=>setRootProject(null)}>{rootProject&&<Tabs key={rootProject.id} items={[
    {key:'roots',label:'根域名',children:<><Input.TextArea rows={5} value={rootText} onChange={e=>setRootText(e.target.value)} placeholder="每行一个根域名，例如 example.com"/><Button type="primary" style={{margin:'12px 0 24px'}} onClick={async()=>{const result=await action(()=>request(`/projects/${rootProject.id}/roots`,'POST',{domains:rootText.split(/[\s,;]+/).filter(Boolean)}),'根域名已导入');if(result){setRootText('');roots.reload();reload()}}}>导入并去重</Button><ErrorBox error={roots.error}/><Table rowKey="id" dataSource={roots.rows} columns={[{title:'根域名',dataIndex:'name'},{title:'启用',dataIndex:'enabled',render:(v,r)=><Switch checked={v} onChange={async enabled=>{await action(()=>request('/roots/'+r.id,'PUT',{enabled}));roots.reload();reload()}}/>}]}/></>},
    {key:'known',label:'已知域名',children:<KnownDomainsManager project={rootProject} request={request}/>},
  ]}/>}</Drawer></>
}
function ScanDrawer({id,onClose}){
 const [data,setData]=useState(null),[error,setError]=useState(''),[tab,setTab]=useState('graph')
 useEffect(()=>{setData(null);setError('');setTab('graph')},[id])
 useEffect(()=>{if(!id)return;let active=true,t;const refresh=async()=>{try{const d=await request('/scans/'+id);if(active){setData(d);setError('')}}catch(e){if(active)setError(e.message)}finally{if(active&&tab!=='graph')t=setTimeout(refresh,5000)}};refresh();return()=>{active=false;clearTimeout(t)}},[id,tab])
 const graphSnapshot=useCallback(scan=>setData(d=>d&&d.scan.id===scan.id?{...d,scan}:d),[])
  return <Drawer title={`扫描批次 #${id||''}`} width={1100} open={!!id} onClose={onClose}>
    <ErrorBox error={error}/>{data&&<>
      <Descriptions size="small" items={[{key:'state',label:'状态',children:<Status value={data.scan.status}/>},{key:'created',label:'创建',children:time(data.scan.created_at)},{key:'finished',label:'完成',children:time(data.scan.finished_at)}]}/>
      <Tabs activeKey={tab} onChange={setTab} destroyInactiveTabPane items={[
        {key:'graph',label:'执行图',children:id&&<TaskGraph key={id} scanID={id} request={request} active={tab==='graph'} onSnapshot={graphSnapshot}/>},
        {key:'jobs',label:'阶段任务',children:<Table rowKey="id" dataSource={data.jobs} pagination={{pageSize:24}} columns={[{title:'根域名',dataIndex:'root'},{title:'阶段',dataIndex:'stage',render:v=>`${stages[v.replace('-feedback','')]||v}${v.endsWith('-feedback')?' · 证书回流':''}`},{title:'状态',dataIndex:'status',render:v=><Status value={v}/>},{title:'尝试',dataIndex:'attempts'},{title:'记录数',dataIndex:'result',render:v=>v.records??'—'},{title:'错误',dataIndex:'error',ellipsis:true}]} expandable={{expandedRowRender:j=><>
          <ErrorBox error={j.error}/><StageTimings result={j.result}/>
          <Space wrap>{(j.result.commands||[]).flatMap((cmd,i)=>[
            cmd.stdout&&<Button size="small" key={i+'o'} href={`/api/jobs/${j.id}/raw/${cmd.stdout}`}>{cmd.tool}{cmd.cached?'（复用）':''} 输出</Button>,
            cmd.stderr&&<Button size="small" key={i+'e'} href={`/api/jobs/${j.id}/raw/${cmd.stderr}`}>{cmd.tool} 日志</Button>
          ])}</Space><Json value={j.result}/>
        </>}}/>},
        {key:'probe-tasks',label:'持久化探测任务',children:<>
          <Paragraph type="secondary">成功目标在阶段重试时复用。端口流水线可提前完成丰富探测；资产在对应阶段提交后汇总。端口/服务任务可在同批次跨根域名复用，Web/TLS 按域名上下文隔离。</Paragraph>
          <Table rowKey={r=>r.kind+':'+r.status} dataSource={data.probe_tasks||[]} pagination={false} columns={[{title:'探测类型',dataIndex:'kind',render:v=>stages[v]||v},{title:'状态',dataIndex:'status',render:v=><Status value={v}/>},{title:'任务数',dataIndex:'total'},{title:'累计尝试',dataIndex:'attempts'}]}/>
        </>},
        {key:'policy',label:'策略快照',children:<><Title level={5}>项目策略</Title><Json value={data.scan.policy}/><Title level={5}>CDN 与共享设施</Title>{data.scan.cdn_config?<Json value={data.scan.cdn_config}/>:<Text type="secondary">历史批次沿用原内置 CDN 规则：跳过已识别共享 IP 端口扫描，Naabu CDN/WAF 限制为 80/443，跳过 CDN 端点的 Nmap 服务识别。</Text>}</>}
      ]}/>
    </>}
  </Drawer>
}
function Scans({project}){
 const [page,setPage]=useState(1),[selected,setSelected]=useState(null),action=useAction(),list=useList('/scans',{project_id:project,page},5000)
  return <><div className="page-heading"><div><Title level={3}>任务</Title><Text type="secondary">按阶段追踪执行、失败原因与原始证据</Text></div><Button onClick={list.reload} icon={<ReloadOutlined/>}>刷新</Button></div><Card><ErrorBox error={list.error}/><DataTable {...list} page={page} setPage={setPage} columns={[{title:'批次',dataIndex:'id',render:v=><Button type="link" onClick={()=>setSelected(v)}>#{v}</Button>},{title:'项目',dataIndex:'project_name'},{title:'状态',dataIndex:'status',render:v=><Status value={v}/>},{title:'阶段进度',render:(_,r)=><Progress size="small" percent={Math.round(r.completed_jobs/Math.max(1,r.total_jobs)*100)} status={r.status==='partial'?'exception':undefined} format={()=>`${r.completed_jobs}/${r.total_jobs}`}/>},{title:'创建时间',dataIndex:'created_at',render:time},{title:'操作',render:(_,r)=><Space><Button size="small" onClick={()=>setSelected(r.id)}>详情</Button>{['queued','running'].includes(r.status)&&<Popconfirm title="取消尚未完成的扫描阶段？" onConfirm={async()=>{await action(()=>request(`/scans/${r.id}/cancel`,'POST'),'已取消');list.reload()}}><Button size="small" danger>取消</Button></Popconfirm>}{['partial','cancelled'].includes(r.status)&&<Button size="small" onClick={async()=>{await action(()=>request(`/scans/${r.id}/retry`,'POST'),'失败阶段及后续阶段已重新排队');list.reload()}}>重试</Button>}</Space>}]}/></Card><ScanDrawer id={selected} onClose={()=>setSelected(null)}/></>
}
function SourceSettings(){
 const [form]=Form.useForm(),action=useAction(),[error,setError]=useState('')
 useEffect(()=>{request('/source-config').then(c=>form.setFieldsValue(Object.fromEntries(['sources','excluded','resolvers'].map(k=>[k,(c[k]||[]).join('\n')])))).catch(e=>setError(e.message))},[form])
 return <><ErrorBox error={error}/><Form form={form} layout="vertical" onFinish={v=>action(()=>request('/source-config','PUT',Object.fromEntries(['sources','excluded','resolvers'].map(k=>[k,(v[k]||'').split(/[\s,]+/).filter(Boolean)]))),'数据源配置已保存；默认 DNS 对新扫描生效，项目可单独覆盖')}><Row gutter={16}>{[['sources','启用来源（留空使用 Subfinder 默认来源）'],['excluded','排除来源'],['resolvers','默认 DNS 解析器 IP 或 IP:port（留空恢复程序默认值）']].map(([name,label])=><Col span={8} key={name}><Form.Item name={name} label={label}><Input.TextArea rows={3}/></Form.Item></Col>)}</Row><Button htmlType="submit" type="primary" style={{marginBottom:20}}>保存数据源配置</Button></Form></>
}
function Settings({projects,reload,user}){
  const isAdmin=user.role==='admin'
  const action=useAction(),dicts=useList('/dictionaries',{},0,isAdmin),users=useList('/users',{},0,isAdmin),[system,setSystem]=useState(null),[editing,setEditing]=useState(null),[form]=Form.useForm()
  useEffect(()=>{if(isAdmin)request('/system').then(setSystem).catch(()=>{})},[isAdmin])
 function edit(u){setEditing(u||{});form.setFieldsValue({username:u?.username||'',role:u?.role||'member',password:''})}
  return <><div className="page-heading"><div><Title level={3}>配置</Title><Text type="secondary">{isAdmin?'项目、执行资源、CDN 策略与团队配置':'项目、根域名与扫描策略'}</Text></div></div><Card><Tabs items={[
  {key:'projects',label:'项目',children:<Projects projects={projects} reload={reload} user={user}/>},
  ...(isAdmin?[
  {key:'execution',label:'执行资源',children:<ExecutionResources request={request}/>},
   {key:'cdn',label:'云入口与共享设施',children:<CDNSettings request={request}/>},
 {key:'dict',label:'字典管理',children:<><Upload accept=".txt" showUploadList={false} beforeUpload={async file=>{const result=await action(async()=>request('/dictionaries','POST',{name:file.name,content:await file.text()}),'字典已清洗并保存');if(result)dicts.reload();return false}}><Button icon={<UploadOutlined/>}>上传自定义字典</Button></Upload><ErrorBox error={dicts.error}/><Table rowKey="id" dataSource={dicts.rows} style={{marginTop:16}} columns={[{title:'名称',dataIndex:'name'},{title:'有效条目',dataIndex:'metadata',render:v=>v.valid},{title:'版本 SHA-256',dataIndex:'sha256',ellipsis:true},{title:'创建时间',dataIndex:'created_at',render:time}]} expandable={{expandedRowRender:r=><Json value={r.metadata}/>}}/></>},
 {key:'users',label:'团队成员',children:<><Button icon={<PlusOutlined/>} onClick={()=>edit(null)}>创建用户</Button><ErrorBox error={users.error}/><Table rowKey="id" dataSource={users.rows} style={{marginTop:16}} columns={[{title:'用户名',dataIndex:'username'},{title:'角色',dataIndex:'role',render:v=>v==='admin'?'管理员':'普通成员'},{title:'创建时间',dataIndex:'created_at',render:time},{title:'操作',render:(_,r)=><Button type="link" onClick={()=>edit(r)}>角色 / 重置密码</Button>}]}/></>},
  {key:'sources',label:'数据源与调度诊断',children:<><SourceSettings/>{system?.capabilities&&<><Title level={5}>本进程运行能力</Title><Alert type="info" showIcon message={`核心扫描引擎已内置；可选截图浏览器${system.capabilities.screenshots?.available?'可用':'未找到'}`} description="单机 serve 的 API 与 Worker 使用同一环境；独立 Worker 的浏览器缺失状态以任务截图证据为准。"/><Json value={system.capabilities}/></>}<Alert type="info" showIcon message="免费数据源起步。来源没有返回资产不等于查询成功；请结合阶段日志查看超时、限流及失败信息。"/><Title level={5}>最近被动发现任务</Title><Table rowKey="id" dataSource={system?.sources||[]} columns={[{title:'任务',dataIndex:'id'},{title:'批次',dataIndex:'scan_id'},{title:'状态',dataIndex:'status',render:v=><Status value={v}/>},{title:'完成',dataIndex:'finished_at',render:time}]} expandable={{expandedRowRender:r=><><ErrorBox error={r.error}/><Json value={r.result}/></>}}/><Title level={5}>调度事件</Title><Table rowKey="id" dataSource={system?.events||[]} columns={[{title:'项目',dataIndex:'project_id'},{title:'事件',dataIndex:'message'},{title:'时间',dataIndex:'created_at',render:time}]}/></>}
  ]:[])]}/></Card><Modal title={editing?.id?'编辑成员':'创建成员'} open={!!editing} onCancel={()=>setEditing(null)} onOk={()=>form.submit()}><Form form={form} layout="vertical" onFinish={async v=>{const result=await action(()=>request(editing.id?'/users/'+editing.id:'/users',editing.id?'PUT':'POST',v),'成员已保存');if(result){setEditing(null);users.reload()}}}><Form.Item name="username" label="用户名" rules={[{required:true}]}><Input disabled={!!editing?.id}/></Form.Item><Form.Item name="role" label="角色"><Select options={[{value:'admin',label:'管理员'},{value:'member',label:'普通成员'}]}/></Form.Item><Form.Item name="password" label={editing?.id?'新密码（留空不修改）':'密码'} rules={[{required:!editing?.id},{min:12}]}><Input.Password autoComplete="new-password"/></Form.Item></Form></Modal></>
}
function Console(){
 const [user,setUser]=useState(undefined),[tab,setTab]=useState('discovery'),[project,setProject]=useState(0),[projects,setProjects]=useState([]),action=useAction()
 const reload=useCallback(()=>request('/projects').then(setProjects).catch(()=>{}),[])
 useEffect(()=>{request('/me').then(setUser).catch(()=>setUser(null));const reset=()=>setUser(null);window.addEventListener('easm-unauthorized',reset);return()=>window.removeEventListener('easm-unauthorized',reset)},[])
 useEffect(()=>{if(user)reload()},[user,reload])
 if(user===undefined)return <div className="loading"><Spin size="large"/></div>
 if(!user)return <Login onLogin={setUser}/>
   const menu=[{key:'discovery',icon:<RadarChartOutlined/>,label:'动态'},{key:'assets',icon:<ApartmentOutlined/>,label:'资产'},{key:'scans',icon:<ScheduleOutlined/>,label:'任务'},{key:'settings',icon:<SettingOutlined/>,label:'配置'}]
  return <Layout className="shell">
    <Layout.Sider width={220} breakpoint="lg" collapsedWidth={64}><div className="brand"><RadarChartOutlined/><span>EASM <small>DISCOVERY</small></span></div><Menu theme="dark" mode="inline" selectedKeys={[tab]} items={menu} onClick={({key})=>setTab(key)}/><div className="sider-note">外部资产持续发现<br/>内部团队工作空间</div></Layout.Sider>
    <Layout>
      <Layout.Header className="header"><Space><Text type="secondary">工作空间</Text><Select value={project} onChange={setProject} style={{width:220}} options={[{value:0,label:'全部项目'},...projects.map(p=>({value:p.id,label:p.name}))]}/></Space><Space><Tag>{user.role==='admin'?'管理员':'成员'}</Tag><Text>{user.username}</Text><Button type="text" icon={<LogoutOutlined/>} onClick={async()=>{await action(()=>request('/logout','POST'));setUser(null)}}>退出</Button></Space></Layout.Header>
      <Layout.Content className="content">
        {tab==='discovery'&&<Discovery key={'d'+project} project={project}/>}
        {tab==='assets'&&<Relations key={'a'+project} project={project}/>}
        {tab==='scans'&&<Scans key={'s'+project} project={project}/>}
        {tab==='settings'&&<Settings key={user.role} projects={projects} reload={reload} user={user}/>}
      </Layout.Content>
      <Layout.Footer className="footer">EASM · 资产关联不等于所有权确认 · 时间显示为浏览器本地时间，日期筛选按所选时区</Layout.Footer>
    </Layout>
  </Layout>
}
createRoot(document.getElementById('root')).render(<ConfigProvider locale={zhCN} theme={{token:{colorPrimary:'#2463eb',borderRadius:8,fontFamily:'Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'}}}><App><Console/></App></ConfigProvider>)
