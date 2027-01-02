import {test} from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {createElement} from "react";
import {renderToStaticMarkup} from "react-dom/server";
import {createServer} from "vite";
import {techniques} from "../techniques.mjs";

test("walkthrough stays in evidence order and preserves unmapped technique IDs",async t=>{
  const fixture=JSON.parse(await readFile(new URL("../../contracts/fixtures/server_incident_view_linux_l1.json",import.meta.url)));
  const server=await createServer({configFile:false,define:{__NEXUS_TECHNIQUES__:JSON.stringify(techniques)},
    server:{middlewareMode:true,ws:false},optimizeDeps:{noDiscovery:true},appType:"custom"});
  t.after(()=>server.close());
  const {Techniques,steps}=await server.ssrLoadModule("/src/Walkthrough.tsx");
  assert.deepEqual(steps.map(step=>step.id),["graph","connections","prediction","intelligence","response"]);
  const markup=renderToStaticMarkup(createElement(Techniques,{ids:[...fixture.incident.technique_ids,"T9999"]}));
  assert.match(markup,/Unix Shell/);
  assert.match(markup,/T9999/);
  assert.match(markup,/Data from Local System/);
  assert.equal(renderToStaticMarkup(createElement(Techniques,{ids:[]})),"");
});
