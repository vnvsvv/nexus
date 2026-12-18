import {strict as assert} from "node:assert";
import {readFile} from "node:fs/promises";
import {test} from "node:test";
import {createServer} from "vite";

const view = JSON.parse(await readFile(new URL(
  "../../contracts/fixtures/server_incident_view_linux_l1.json", import.meta.url,
)));
import {createElement} from "react";
import {renderToStaticMarkup} from "react-dom/server";

test("responder-only dry runs preview exact params and use the gateway receipt", async t => {
  const vite = await createServer({
    configFile: false,
    define: {__NEXUS_FIXTURE_MODE__: "false"},
    optimizeDeps: {noDiscovery: true},
    server: {middlewareMode: true, ws: false},
    appType: "custom",
  });
  t.after(() => vite.close());
  const gateway = {role: "responder", username: "test", csrf_token: "test-only"};
  const viewer = {...gateway, role: "viewer"};
  const requests = [];
  const originalFetch = globalThis.fetch;
  const OriginalRequest = globalThis.Request;
  t.after(() => { globalThis.fetch = originalFetch; globalThis.Request = OriginalRequest; });
  globalThis.Request = class extends OriginalRequest {
    constructor(input, init) {
      super(typeof input === "string" ? new URL(input, "https://gateway.test") : input, init);
    }
  };
  let status = 201;
  globalThis.fetch = async req => {
    requests.push(req);
    const data = status === 201 ? {...await req.clone().json(), command_id: "cmd-server", dry_run: false}
      : {error: "rejected", details: ["specific detail", "second detail"]};
    return Response.json(data, {status});
  };
  const {sendDryRun} = await vite.ssrLoadModule("/src/api.ts");
  const {Actions, makePreview, historyStatus} = await vite.ssrLoadModule("/src/ResponsePanel.tsx");
  const render = session => renderToStaticMarkup(createElement(Actions, {view, session, choose() {}}));
  assert.equal(render(viewer), "");
  assert.equal(render(null), "");
  assert.match(render(gateway), /Block destination/);
  const [process] = view.incident.process_nodes;
  const [connection] = view.incident.connections;
  const make = choice => makePreview(view.incident, gateway, choice);
  const block = make({action: "block_destination", connection});
  assert.deepEqual(block.params, {dst_ip: connection.dst_ip, dst_port: connection.dst_port, protocol: connection.protocol});
  assert.equal(make({action:"block_connection", connection}).params.src_ip, connection.src_ip);
  assert.equal(make({action:"terminate_process", process}).params.process_instance_id, process.process_instance_id);
  assert.throws(() => make({action:"terminate_process", process: {...process, placeholder:true}}));
  assert.throws(() => make({action:"terminate_process", process: {...process, pid:4}}));
  view.server.response_history.push({command:block, result:null});
  assert.match(render(gateway), /Unblock/);
  const delivered = {...block, status: "delivered"};
  assert.equal(historyStatus({command: delivered, result: null}), "delivered, no result");
  assert.equal(historyStatus({command: {...block, status: "queued"}, result: null}), "queued");
  const result = JSON.parse(await readFile(new URL(
    "../../contracts/fixtures/response_result_example.json", import.meta.url,
  )));
  assert.equal(historyStatus({command: {...delivered, command_id: result.command_id}, result}), result.status);
  const cmd = make({action:"unblock", block});
  assert.deepEqual(cmd.params, {block_id:block.command_id});
  assert.equal(cmd.dry_run, true);
  await assert.rejects(sendDryRun(cmd, viewer));
  await assert.rejects(sendDryRun({...cmd, dry_run:false}, gateway));
  assert.equal(requests.length, 0);
  const receipt = await sendDryRun(cmd, gateway);
  assert.equal(receipt.command_id, "cmd-server");
  assert.equal(receipt.dry_run, false);
  const [request] = requests;
  assert.equal(request.method, "POST");
  assert.equal(new URL(request.url).pathname, "/api/v1/response/commands");
  assert.equal(request.headers.get("X-CSRF-Token"), gateway.csrf_token);
  assert.equal(request.credentials, "same-origin");
  assert.deepEqual(await request.json(), cmd);
  for (status of [400,403,429]) {
    await assert.rejects(sendDryRun(cmd, gateway), /specific detail.*second detail/s);
  }
  status = 503;
  await assert.rejects(sendDryRun(cmd, gateway), /disabled/);
});
