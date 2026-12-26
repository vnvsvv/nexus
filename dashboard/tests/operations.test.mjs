import {test} from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {createServer} from "vite";

const fixture = JSON.parse(await readFile(new URL("../../contracts/fixtures/server_incident_view_linux_l1.json", import.meta.url)));
const flow = JSON.parse(await readFile(new URL("../../contracts/fixtures/flow_record_example.json", import.meta.url)));

test("workspace data, actions and evidence", async t => {
  const vite = await createServer({configFile:false, define:{__NEXUS_FIXTURE_MODE__:"false"},
    server:{middlewareMode:true,ws:false}, optimizeDeps:{noDiscovery:true}, appType:"custom"});
  t.after(() => vite.close());
  const ops = await vite.ssrLoadModule("/src/operations.ts");
  const {incident} = fixture;
  const list = [incident,{...incident, severity:"low", endpoint_id:"other", title:"Another event", status:"closed"}];
  const filters = {q:"PyThOn3", status:incident.status, endpoint:incident.endpoint_id, severity:"high"};
  await t.test("search, endpoint, status and severity intersect", () => {
    assert.deepEqual(ops.filterIncidents(list,filters),[incident]);
    for (const [field,value] of Object.entries({endpoint:"other",severity:"low",status:"closed",q:"absent"})) {
      assert.equal(ops.filterIncidents(list,{...filters,[field]:value}).length,0);
    }
    assert.deepEqual(ops.filterIncidents(list,{...filters,q:incident.technique_ids[0]}),[incident]);
  });
  await t.test("JSON download retains the exact complete view and sanitizes filenames", () => {
    const file=ops.evidenceFile(fixture);
    assert.deepEqual(JSON.parse(file.json), fixture);
    assert.match(file.name,/^[\w.-]+\.json$/);
  });
  await t.test("only responders can preview supported IPv4 destination dry runs", () => {
    const session={username:"test",role:"responder"};
    const alert={flow,incident_id:incident.incident_id};
    assert.throws(()=>ops.blockPreview(alert,null));
    assert.throws(()=>ops.blockPreview(alert,{...session,role:"viewer"}));
    for(const invalid of [undefined,{...flow,protocol:1},{...flow,dst_ip:"::1"},{...flow,dst_port:0}]) {
      assert.throws(()=>ops.blockPreview({flow:invalid},session));
    }
    const cmd=ops.blockPreview(alert,session);
    assert.equal(cmd.action,"block_destination");
    assert.equal(cmd.dry_run,true);
    assert.equal(cmd.incident_id,incident.incident_id);
    assert.deepEqual(cmd.params,{dst_ip:flow.dst_ip,dst_port:flow.dst_port,protocol:"TCP"});
    assert.equal(ops.blockPreview({flow:{...flow,protocol:17}},session).params.protocol,"UDP");
  });
  await t.test("buckets preserve counts and ignore missing alert times", () => {
    const alerts=[{created_utc:"2026-11-15T17:00:00Z"}, {created_utc:"2026-11-15T18:00:00Z"}, {}, {created_utc:"bad"}];
    const series=ops.alertSeries(alerts);
    assert.equal(series.reduce((n,b)=>n+b.count,0),2);
    assert.equal(series.at(-1).count,1);
    assert.deepEqual(ops.alertSeries([]),[]);
  });
  await t.test("history distinguishes transport, results, dry runs and failures", async () => {
    const {historyStatus}=ops;
    const command={status:"delivered"};
    assert.equal(historyStatus({command}),"delivered, no result");
    for(const status of ["dry_run","failed","executed","denied"]) {
      assert.equal(historyStatus({command,result:{status}}),status);
    }
  });
  await t.test("missing results and unknown protocols stay explicit", () => {
    assert.equal(ops.historyStatus({command:{}}),"unreported");
    assert.equal(ops.protocol(47),"IP 47");
    assert.equal(ops.canBlock({...flow,protocol:47}),false);
    assert.equal(ops.canBlock({...flow,dst_ip:"999.0.0.1"}),false);
    assert.equal(ops.canBlock({...flow,dst_port:65536}),false);
    const session={username:"test",role:"responder"};
    assert.equal("incident_id" in ops.blockPreview({flow,incident_id:null},session),false);
  });
  await t.test("read paths use cookies, honor pagination and report expired sessions", async () => {
    const original=globalThis.fetch, NativeRequest=globalThis.Request;
    t.after(()=>{globalThis.fetch=original;globalThis.Request=NativeRequest;});
    globalThis.Request=class extends NativeRequest {
      constructor(input,init){super(typeof input==="string"?new URL(input,"https://gateway.test"):input,init)}
    };
    let expired=false;
    const requests=[];
    globalThis.fetch=async req=>{
      const url=new URL(req.url);
      requests.push(url.pathname);
      assert.equal(req.credentials,"same-origin");
      assert.equal(req.headers.has("authorization"),false);
      if(expired)return Response.json({}, {status:401});
      if (url.pathname.endsWith("/incidents")) {
        const offset=Number(url.searchParams.get("offset"));
        return Response.json({items:[{...incident,incident_id:"id"+offset}],total:2});
      }
      return Response.json(url.pathname.endsWith("/alerts")?[{flow}]:[{command:{command_id:"cmd-a"}},{}]);
    };
    const api=await vite.ssrLoadModule("/src/api.ts");
    const session={role:"viewer"}, signal=new AbortController().signal;
    let notices=0;
    const stop=api.watchUnauthorized(session,()=>notices++);
    assert.equal((await api.listIncidents(signal,session)).items.length,2);
    assert.equal((await api.listAlerts(signal,session))[0].flow.flow_id,flow.flow_id);
    assert.equal((await api.listResponses(signal,session)).length,1);
    assert.deepEqual(requests,["/api/v1/incidents","/api/v1/incidents","/api/v1/network/alerts","/api/v1/response/commands"]);
    expired=true;
    await assert.rejects(api.listIncidents(signal,session));
    await assert.rejects(api.listAlerts(signal,session));
    await assert.rejects(api.listResponses(signal,session));
    assert.equal(notices,3);
    stop();
  });
});
