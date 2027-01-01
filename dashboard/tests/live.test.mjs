import {strict as assert} from "node:assert";
import {readFile} from "node:fs/promises";
import {test} from "node:test";
import {createServer} from "vite";

const view = JSON.parse(await readFile(new URL(
  "../../contracts/fixtures/server_incident_view_linux_l1.json", import.meta.url,
)));
import {setTimeout as wait} from "node:timers/promises";

test("named events coalesce, filter by incident and recheck the session on stream errors", async t => {
  const vite = await createServer({
    configFile: false,
    define: {__NEXUS_FIXTURE_MODE__: "false"},
    optimizeDeps: {noDiscovery: true},
    server: {middlewareMode: true, ws: false},
    appType: "custom",
  });
  t.after(() => vite.close());
  const {subscribe} = await vite.ssrLoadModule("/src/live.ts");
  const id = view.incident.incident_id;
  let stream, refreshes = 0, ended = 0, checks = 0, status, busy = false;
  class Events extends EventTarget {
    readyState = 1;
    constructor(path) {
      super();
      assert.equal(path, "/api/v1/stream");
      stream = this;
    }
    close() { this.readyState = 2; }
    emit(type, key) {
      this.dispatchEvent(new MessageEvent(type, {data: JSON.stringify({type, id: key, payload_summary: {}})}));
    }
  }
  const session = {username: "a", role: "viewer", expires_utc: "2031-01-01T00:00:00Z", csrf_token: "test"};
  const originalFetch = globalThis.fetch;
  const originalSource = globalThis.EventSource;
  globalThis.EventSource = Events;
  globalThis.fetch = async path => {
    assert.equal(path, "/auth/session");
    return ++checks === 1 ? Response.json(session) : new Response(null, {status: 401});
  };
  t.after(() => {globalThis.fetch = originalFetch; globalThis.EventSource = originalSource;});
  const router = {
    state: {matches: [{params: {id}}], get revalidation() {return busy ? "loading" : "idle";}, navigation: {state:"idle"}},
    revalidate() {refreshes++;},
  };
  const stop = subscribe(router, session, value => {status = value;}, () => ended++);
  t.after(stop);
  stream.emit("incident.updated", "other");
  stream.emit("message", id);
  await wait(330);
  assert.equal(refreshes, 0);
  busy = true;
  stream.emit("incident.updated", id);
  stream.emit("incident.updated", id);
  await wait(330);
  assert.equal(refreshes, 0);
  busy = false;
  await wait(330);
  assert.equal(refreshes, 1);
  router.state.matches[0].params = {};
  stream.emit("incident.created", "new");
  stream.emit("response.updated", "cmd-1");
  stream.emit("network_alert.created", "alert-1");
  await wait(330);
  assert.equal(refreshes, 2);
  stream.dispatchEvent(new Event("error"));
  await wait(10);
  assert.match(status, /Reconnecting/);
  assert.equal(ended, 0);
  stream.dispatchEvent(new Event("open"));
  await wait(330);
  assert.equal(refreshes, 3);
  stream.dispatchEvent(new Event("error"));
  await wait(10);
  assert.equal(ended, 1);
  assert.equal(stream.readyState, 2);
});
