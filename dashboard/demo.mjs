import {techniques} from "./techniques.mjs";
// Isolated local demonstration. No proxy, no gateway credentials, no executor.
import {randomUUID} from "node:crypto";
import {readFile} from "node:fs/promises";
import {createServer} from "vite";

const view = JSON.parse(await readFile(new URL("../contracts/fixtures/server_incident_view_linux_l1.json", import.meta.url)));
const first = view.incident;
const flow = view.server.network_evidence[0].flows[0];
const at = delta => new Date(Date.parse(first.detected_at_utc) - delta).toISOString();
const csrf = randomUUID();
const cases = [view];
for (const [title, severity, endpoint, status] of [
  ["Unusual outbound transfer", "critical", "windows-vm-01", "open"],
  ["Unexpected process ancestry", "medium", "linux-vm-01", "open"],
  ["Repeated DNS requests", "low", "windows-vm-01", "closed"],
  ["Unrecognized executable", "high", "windows-vm-01", "closed"],
]) {
  const time = at(cases.length * 1275000);
  cases.push({
    incident: {...first, title, severity, status, endpoint_id:endpoint, os:endpoint.split("-")[0],
      incident_id:endpoint+":demo-"+cases.length, detected_at_utc:time, updated_at_utc:time,
      rule_matches:[], process_nodes:[], connections:[], relationships:[], technique_ids:[], evidence:[],
      root_process_instance_id:null, gaps:[{code:"demo",message:"Synthetic example. No endpoint evidence captured."}]},
    server: {received_at_utc:time, correlations:[], network_evidence:[], enrichment:[], response_history:[], network_alert_ids:[]}
  });
}

const alerts = [];
const hourly = [1,2,1,3,4,2,2,6,4,3,5,8,5,6,3,2,4,6,4,8,11,6,7,5];
for (const [hour, count] of hourly.reverse().entries()) {
  for (let n=0; n<count; n++) {
    const i = alerts.length;
    const created_utc = at(hour*3600000 + n*150000 - 16000);
    const [dst_ip,dst_port,application_name] = [
      ["192.168.20.10",8443,"HTTP"],["203.0.113.8",443,"TLS"],
      ["198.51.100.34",53,"DNS"],["192.0.2.80",8080,"HTTP"],["203.0.113.20",22,"SSH"]
    ][i%5];
    const protocol = dst_port === 53 ? 17 : 6;
    const ml = {...flow.ml,score:[0.932,0.754,0.682,0.813,0.971,0.705][i%6],
      label:"suspicious",predicted_at_utc:created_utc};
    const gateway_connection_id = i ? "demo:conn-"+i : flow.gateway_connection_id;
    const record = i ? {...flow,ml,protocol,dst_ip,dst_port,application_name,gateway_connection_id,
      flow_id:"demo:flow-"+i,src_ip:"192.168.10."+(10+i%18),src_port:51542+i*3,
      first_seen_utc: new Date(Date.parse(created_utc)-16988).toISOString(),
      last_seen_utc: new Date(Date.parse(created_utc)-14900).toISOString(),
      features:{...flow.features,protocol,l4_dst_port:dst_port,
        ...(protocol===17 ? {tcp_flags:0,client_tcp_flags:0,server_tcp_flags:0} : {})}}
      : Object.assign(flow,{ml});
    const linked = i%3===1 ? null : cases[i ? 1+i%4 : 0];
    const alert_id = "demo:alert-"+(1000+i);
    linked?.server.network_alert_ids.push(alert_id);
    alerts.push({alert_id,created_utc,gateway_connection_id,incident_id:linked?.incident.incident_id ?? null,flow:record});
  }
}
const items = cases.map(({incident:i,server})=>({
  incident_id:i.incident_id, incident_version:i.incident_version, endpoint_id:i.endpoint_id,
  os:i.os, status:i.status, severity:i.severity, confidence:i.confidence, title:i.title,
  detected_at_utc:i.detected_at_utc, technique_ids:i.technique_ids,
  correlation_summary: {matched:server.correlations.length,ml_suspicious:server.network_alert_ids.length},
  local_response_status:i.local_response.status
}));

const endpoints = [
  {endpoint_id:"linux-vm-01",os:"Linux",ip_addresses:["192.168.10.10"],sensor_status:"ok",
    agent_version:"0.1.0",last_heartbeat_utc:at(7000),clock_offset_ms:-3.2,dry_run:true},
  {endpoint_id:"windows-vm-01",os:"Windows",ip_addresses:["192.168.20.10"],sensor_status:"degraded",
    agent_version:"0.1.0",last_heartbeat_utc:at(24000),clock_offset_ms:22,dry_run:true},
];

const history = ["queued","dry_run","delivered","denied","failed","executed"].map((status,i)=>{
  const {flow:f,incident_id} = alerts[i];
  const command_id = "cmd-demo-"+i;
  const pending = status==="queued" || status==="delivered";
  return {
    command:{command_id,incident_id,created_utc:at(30000*i-20000),requested_by:"user:demo",
      dry_run:i<3,action:"block_destination",target_kind:"gateway",status:pending?status:"completed",
      params:{protocol:f.protocol===6?"TCP":"UDP",dst_ip:f.dst_ip,dst_port:f.dst_port}},
    result:pending ? null : {command_id,status,executor:"gateway",executed_utc:at(30000*i-21000),
      detail:{message:"Illustrative outcome only. No network action performed."}}
  };
});

async function respond(req,res,next) {
  const {pathname:path,searchParams} = new URL(req.url,"http://127.0.0.1");
  if (!path.startsWith("/auth/") && !path.startsWith("/api/")) return next();
  const json = (data,status=200)=>{
    res.writeHead(status,{"Content-Type":"application/json","Cache-Control":"no-store"});
    res.end(JSON.stringify(data));
  };
  if (req.method==="GET") {
    if (path==="/auth/session") return json({username:"demo",role:"responder",csrf_token:csrf,
      expires_utc:new Date(Date.now()+86400000).toISOString()});
    if (path==="/api/v1/endpoints") return json(endpoints);
    if (path==="/api/v1/stats") return json({incidents:items.length,endpoints:endpoints.length,commands:history.length});
    if (path==="/api/v1/health") return json({status:"ok",model_version:flow.ml.model_version,server_time_utc:at(-20000)});
    if (path==="/api/v1/stream") {
      res.writeHead(200,{"Content-Type":"text/event-stream","Cache-Control":"no-cache"});
      res.write(": demo\n\n");
      const timer = setInterval(()=>res.write(": demo\n\n"),20000);
      res.on("close",()=>clearInterval(timer));
      return;
    }
    if (path==="/api/v1/incidents") {
      const start=Number(searchParams.get("offset"));
      return json({items:items.slice(start,start+Number(searchParams.get("limit")||500)),total:items.length});
    }
    if (path.startsWith("/api/v1/incidents/")) {
      const c=cases.find(c=>encodeURIComponent(c.incident.incident_id)===path.split("/").at(-1));
      if (c) return json({...c,server:{...c.server,response_history:history.filter(h=>h.command.incident_id===c.incident.incident_id)}});
    }
    if (path==="/api/v1/network/alerts") return json(alerts);
    if (path==="/api/v1/response/commands") return json(history.slice(0,500));
  }
  if (req.method==="POST" && path==="/api/v1/response/commands") {
    if (req.headers["x-csrf-token"]!==csrf) return json({error:"Invalid demo session"},403);
    let body="";
    for await (const chunk of req) {
      body+=chunk;
      if (body.length>8192) return json({error:"Command too large"},413);
    }
    let data;
    try { data=JSON.parse(body); } catch { return json({error:"Invalid body"},400); }
    if (data?.dry_run!==true || !data.command_id || !data.params || typeof data.action!=="string")
      return json({error:"Only simulated commands are supported"},400);
    const command={...data,status:"completed"};
    history.unshift({command,result:{command_id:command.command_id,executed_utc:new Date().toISOString(),
      status:"dry_run",executor:"local demo",detail:{message:"Simulation only. No traffic changed."}}});
    return json(command,201);
  }
  json({error:"No such demo route"},404);
}

const server = await createServer({
  configFile:false,mode:"demo",envFile:false,define:{__NEXUS_TECHNIQUES__:JSON.stringify(techniques),__NEXUS_FIXTURE_MODE__:"false"},
  server:{host:"127.0.0.1",port:5178,strictPort:true,cors:false},
  plugins:[{name:"local-examples",configureServer(vite){
    vite.middlewares.use((req,res,next)=>respond(req,res,next).catch(next));
  }}],
});
await server.listen();
server.printUrls();
