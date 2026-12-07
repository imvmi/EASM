import React, {useEffect, useState} from 'react'
import {Alert, Button, Card, Col, Form, Input, Row, Select, Space, Switch, Typography} from 'antd'

const {Paragraph, Title} = Typography
const formValues = config => ({...config, cname_suffixes: (config.cname_suffixes || []).join('\n'), ip_ranges: (config.ip_ranges || []).join('\n'), entry_rules: (config.entry_rules || []).map(r=>({...r,web_ports:(r.web_ports||[]).join(','),web_paths:(r.web_paths||[]).join('\n')}))})
const lines = value => (value || '').split(/[\s,;]+/).filter(Boolean)

export default function CDNSettings({request}) {
  const [form] = Form.useForm()
  const [data, setData] = useState(null), [error, setError] = useState(''), [busy, setBusy] = useState(false), [saved, setSaved] = useState(false)
  useEffect(() => {
    let active = true
    request('/cdn-config').then(result => {
      if (active) {setData(result); form.setFieldsValue(formValues(result.config))}
    }).catch(e => {if (active) setError(e.message)})
    return () => {active = false}
  }, [form, request])
  async function save(values) {
    setBusy(true); setError(''); setSaved(false)
    try {
      const result = await request('/cdn-config', 'PUT', {...values, cname_suffixes: lines(values.cname_suffixes), ip_ranges: lines(values.ip_ranges),entry_rules:(values.entry_rules||[]).map(r=>({...r,web_ports:lines(r.web_ports).map(Number),web_paths:lines(r.web_paths)}))})
      setData(result); form.setFieldsValue(formValues(result.config)); setSaved(true)
    } catch (e) {setError(e.message)} finally {setBusy(false)}
  }
  return <>
    <Paragraph>分类管理 CDN、DNS 调度、ALB、API 网关和共享托管入口，独立配置识别依据与探测策略，适用于全部项目。</Paragraph>
    <Alert type="info" showIcon message="保存后对新创建的扫描批次生效" description="每个批次保存 CDN 配置快照，正在执行的批次及其重试继续使用原规则。域名级 Web/TLS 探测与项目截图策略继续执行，资产归属标签不改变扫描范围。" style={{marginBottom: 20}}/>
    {error && <Alert type="error" showIcon message={error} style={{marginBottom: 16}}/>}
    {saved && <Alert type="success" showIcon message="云入口与共享设施配置已保存，将用于新扫描批次。" style={{marginBottom: 16}}/>}
    <Form form={form} layout="vertical" onFinish={save} onValuesChange={() => setSaved(false)} disabled={!data || busy}>
      <Title level={5}>云入口分类规则</Title>
      <Paragraph type="secondary">匹配原始域名和解析结果中的 CNAME，保留业务 Host/SNI；仅探测业务域名，不生成额外裸 IP Web 探测。多个规则同时命中时保留全部依据，跳过策略优先。DNS 调度本身不证明共享；ALB 默认保留项目端口发现、跳过通用 Nmap，且无共享规则冲突时不受 Naabu 80/443 限制。</Paragraph>
      <Form.List name="entry_rules">{(fields,{add,remove})=><>
        {fields.map(({key,name,...rest})=><Card key={key} size="small" title={`规则 ${name+1}`} style={{marginBottom:12}} extra={<Button danger size="small" onClick={()=>remove(name)}>移除</Button>}>
          <Row gutter={16}>
            <Col xs={24} lg={10}><Form.Item {...rest} name={[name,'suffix']} label="域名 / CNAME 后缀" rules={[{required:true}]}><Input placeholder="alb.aliyuncsslb.com"/></Form.Item></Col>
            <Col xs={12} lg={7}><Form.Item {...rest} name={[name,'type']} label="类型" rules={[{required:true}]}><Select options={Object.entries({cdn:'CDN',dns_dispatch:'DNS 调度',alb:'ALB',api_gateway:'API 网关',shared:'共享托管'}).map(([value,label])=>({value,label}))}/></Form.Item></Col>
            <Col xs={12} lg={7}><Form.Item {...rest} name={[name,'provider']} label="服务商" rules={[{required:true,max:100}]}><Input/></Form.Item></Col>
            <Col xs={12} lg={6}><Form.Item {...rest} name={[name,'port_scan']} label="IP 端口发现" rules={[{required:true}]}><Select options={[{value:'project',label:'按项目端口范围'},{value:'skip',label:'跳过'}]}/></Form.Item></Col>
            <Col xs={12} lg={6}><Form.Item {...rest} name={[name,'service_scan']} label="Nmap 服务识别" rules={[{required:true}]}><Select options={[{value:'probe',label:'探测开放端口'},{value:'skip',label:'跳过'}]}/></Form.Item></Col>
            <Col xs={24} lg={12}><Form.Item {...rest} name={[name,'web_ports']} label="补充 Web / TLS 端口" rules={[{required:true}]} extra="保留 80/443 和已发现端口；每条规则最多 32 个补充端口。"><Input placeholder="80,443,8001,8443"/></Form.Item></Col>
            <Col xs={24} lg={12}><Form.Item {...rest} name={[name,'web_paths']} label="Web 探测路径" rules={[{required:true}]} extra="始终保留 /，每条规则最多 10 个路径；不含查询参数。404 仅表示当前路径未命中。"><Input.TextArea rows={2} placeholder={'/\n/health'}/></Form.Item></Col>
            <Col xs={24} lg={12}><Form.Item {...rest} name={[name,'source']} label="识别依据 / 文档来源"><Input.TextArea rows={2} maxLength={1000}/></Form.Item></Col>
          </Row>
        </Card>)}
        <Button style={{marginBottom:20}} onClick={()=>add({suffix:'',type:'alb',provider:'',source:'自定义规则',port_scan:'project',service_scan:'skip',web_ports:'80,443',web_paths:'/'})}>添加云入口规则</Button>
      </>}</Form.List>
      <Title level={5}>共享设施规则</Title>
      <Row gutter={24}>
        <Col xs={24} lg={12}><Form.Item name="cname_suffixes" label="共享设施 CNAME 后缀" extra="每行一项，最多 500 条；匹配后缀本身及其子域名。支持 *.example.net 写法，保存时规范化。留空表示停用此类规则。"><Input.TextArea aria-label="共享设施 CNAME 后缀" rows={10} placeholder="cloudfront.net&#10;cdn.example.net"/></Form.Item></Col>
        <Col xs={24} lg={12}><Form.Item name="ip_ranges" label="共享设施 IP / CIDR" extra="每行一个 IPv4、IPv6 或 CIDR，最多 1000 条。命中后同样视为共享设施；留空表示不使用自定义 IP 规则。"><Input.TextArea aria-label="共享设施 IP / CIDR" rows={10} placeholder="203.0.113.10&#10;203.0.113.0/24&#10;2001:db8::/32"/></Form.Item></Col>
      </Row>
      <Title level={5}>共享设施与工具兜底策略</Title>
      <Form.Item name="skip_shared_ports" label="跳过规则命中的共享 IP 端口扫描" valuePropName="checked" extra="开启时，命中上述 CNAME 或 IP/CIDR 规则的 IP 不进入 Naabu 端口扫描。关闭时按项目端口范围扫描，并继续受下方 Naabu CDN/WAF 策略约束。"><Switch aria-label="跳过共享 IP 端口扫描"/></Form.Item>
      <Form.Item name="exclude_cdn_ports" label="Naabu 识别的 CDN/WAF 仅探测 80、443" valuePropName="checked" extra="使用 Naabu 内置识别能力处理未被上述规则跳过的 IP。关闭后使用项目选择的 Top 1000 或全部 TCP 端口；识别结果仍然保留。"><Switch aria-label="CDN WAF 仅探测 80 443"/></Form.Item>
      <Form.Item name="skip_cdn_services" label="跳过 CDN / 共享设施的 Nmap 服务识别" valuePropName="checked" extra="开启时跳过带 CDN 标记或命中共享设施规则的端点；关闭后对实际发现的开放端口执行 Nmap 服务识别。"><Switch aria-label="跳过 CDN 服务识别"/></Form.Item>
      <Space wrap><Button type="primary" htmlType="submit" loading={busy}>保存云入口配置</Button><Button onClick={() => {form.setFieldsValue(formValues(data.defaults)); setSaved(false)}}>填入内置默认值（保存后生效）</Button></Space>
    </Form>
    <Paragraph type="secondary" style={{marginTop: 20}}>分类是入口识别证据，不是 IP 所有权或源站确认。匹配依据、业务域名、当次 IP 和有效策略会保存到执行证据；已有批次保留原配置。命中入口或共享设施规则时保留业务 Host/SNI；未识别入口使用域名和裸 IP 探测。多条规则同时命中时，较严格策略优先。</Paragraph>
  </>
}
