import {test} from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {createServer} from "vite";
import {createElement} from "react";
import {renderToStaticMarkup} from "react-dom/server";

const heartbeat=JSON.parse(await readFile(new URL("../../contracts/fixtures/heartbeat_example.json",import.meta.url)));

test("endpoint monitoring", async t=>{
  const vite=await createServer({configFile:false,define:{__NEXUS_FIXTURE_MODE__:"false"},
    server:{middlewareMode:true,ws:false},optimizeDeps:{noDiscovery:true},appType:"custom"});
  t.after(()=>vite.close());
  const {matchesEndpoint,counter,utcLabel,mode}=await vite.ssrLoadModule("/src/monitoring.ts");
  const row={...heartbeat,last_heartbeat_utc:heartbeat.sent_at_utc};
  await t.test("heartbeat fields stay distinct from missing values",()=>{
    assert.equal(mode(row.dry_run),"Dry run");
    assert.equal(mode(false),"Live");
    assert.equal(mode(undefined),"Unknown");
    assert.equal(mode(null),"Unknown");
    assert.equal(utcLabel("bad"),"Unknown");
    assert.equal(utcLabel(row.last_heartbeat_utc),"2026-11-15 10:30:00 UTC");
    assert.equal(utcLabel("2026-11-15T10:30:00"),"Unknown");
    assert.equal(counter({incidents:0},"incidents"),0);
    for(const invalid of [null, undefined, "0", NaN, -1, 0.2]) {
      assert.equal(counter({endpoints:invalid},"endpoints"),"—");
    }
  });
  await t.test("inventory never infers an event rate from heartbeat data",async()=>{
    const {Inventory}=await vite.ssrLoadModule("/src/Endpoints.tsx");
    const rows=[row,{endpoint_id:"no-rate",clock_offset_ms:0}];
    const html=renderToStaticMarkup(createElement(Inventory,{rows}));
    assert.match(html,/<th scope="col">Events per minute<\/th>/);
    assert.equal(html.split('<td data-label="Events per minute">Not reported</td>').length-1,rows.length);
    assert.match(html,/0 ms/);
  });
  await t.test("search intersects sensor state and mode",()=>{
    for(const q of ["VM-01",row.ip_addresses[0],row.agent_version]) {
      assert.ok(matchesEndpoint(row,q,"ok","Dry run"));
    }
    assert.ok(!matchesEndpoint(row,"","down",""));
    assert.ok(!matchesEndpoint(row,"","","Live"));
    assert.ok(matchesEndpoint({},"","Unknown","Unknown"));
  });
  const original=globalThis.fetch, NativeRequest=globalThis.Request;
  t.after(()=>{globalThis.fetch=original;globalThis.Request=NativeRequest;});
  globalThis.Request=class extends NativeRequest {
    constructor(input,init){super(typeof input==="string"?new URL(input,"https://gateway.test"):input,init)}
  };
  const seen=[];
  const payloads={
    "/api/v1/stats":{incidents:0,endpoints:1,commands:2},
    "/api/v1/endpoints":[row],
    "/api/v1/health":{model_version:"example",server_time_utc:heartbeat.sent_at_utc}
  };
  const codes={};
  globalThis.fetch=async req=>{
    const path=new URL(req.url).pathname;
    seen.push([path,req.method,req.credentials,req.headers.has("Authorization")]);
    return Response.json(payloads[path],{status:codes[path]??200});
  };
  const api=await vite.ssrLoadModule("/src/api.ts");
  const session={role:"viewer"}, signal=new AbortController().signal;
  let notices=0;
  const stop=api.watchUnauthorized(session,()=>notices++);
  t.after(stop);
  await t.test("reads only documented routes with session cookies",async()=>{
    const result=await api.loadMonitoring(signal,session);
    assert.deepEqual(result.endpoints.data,[row]);
    assert.equal(result.stats.data.incidents,0);
    assert.equal(result.health.data.model_version,"example");
    assert.deepEqual(seen.sort(),Object.keys(payloads).sort().map(path=>[path,"GET","same-origin",false]));
  });
  await t.test("unimplemented and failed routes never turn into empty inventories",async()=>{
    codes["/api/v1/endpoints"]=404;
    codes["/api/v1/health"]=503;
    const result=await api.loadMonitoring(signal,session);
    assert.equal(result.endpoints.status,404);
    assert.equal(result.endpoints.data,undefined);
    assert.equal(result.stats.data.commands,2);
    assert.equal(result.health.status,503);
    assert.equal(notices,0);
    codes["/api/v1/health"]=401;
    await api.loadMonitoring(signal,session);
    assert.equal(notices,1);
  });
});
