import {strict as assert} from "node:assert";
import {readFile} from "node:fs/promises";
import {test} from "node:test";
import {createServer} from "vite";

test("dashboard uses cookie sessions and protects pin and logout requests", async () => {
  const gatewaySession = {
    username: "analyst",
    role: "responder",
    csrf_token: "disposable-test-csrf",
    expires_utc: "2030-01-01T00:00:00Z",
  };
  const requests = [];
  const originalFetch = globalThis.fetch;
  const OriginalRequest = globalThis.Request;
  let nextResponse = () => Response.json(gatewaySession);
  globalThis.Request = class extends OriginalRequest {
    constructor(input, init) {
      super(typeof input === "string" ? new URL(input, "https://gateway.test") : input, init);
    }
  };
  globalThis.fetch = async (input, init) => {
    requests.push(new Request(input, init));
    return nextResponse();
  };
  const vite = await createServer({
    configFile: false,
    define: {__NEXUS_FIXTURE_MODE__: "false"},
    optimizeDeps: {noDiscovery: true},
    server: {middlewareMode: true, ws: false},
    appType: "custom",
  });
  try {
    const {getSession, signIn, signOut, sessionDeadline, loginFailure, SessionError} = await vite.ssrLoadModule("/src/session.ts");
    const {getIncident, listIncidents, pinCandidate, watchUnauthorized} = await vite.ssrLoadModule("/src/api.ts");
    const signal = new AbortController().signal;
    assert.match(loginFailure(new SessionError(403)), /NEXUS_ALLOWED_ORIGINS/);
    assert.match(loginFailure(new SessionError(401)), /Invalid username/);
    assert.match(loginFailure(new Error()), /connection/);

    assert.deepEqual(await getSession(signal), gatewaySession);
    assert.equal(new URL(requests.at(-1).url).pathname, "/auth/session");
    assert.equal(requests.at(-1).cache, "no-store");

    const session = await signIn("analyst", "disposable-test-password");
    const login = requests.at(-1);
    assert.equal(new URL(login.url).pathname, "/auth/login");
    assert.equal(login.credentials, "same-origin");
    assert.deepEqual(await login.json(), {username: "analyst", password: "disposable-test-password"});

    const fixture = JSON.parse(await readFile(new URL(
      "../../contracts/fixtures/server_incident_view_linux_l1.json", import.meta.url,
    )));
    nextResponse = () => Response.json(fixture);
    assert.deepEqual(await getIncident(fixture.incident.incident_id, signal, session), fixture);
    assert.equal(requests.at(-1).credentials, "same-origin");
    assert.equal(requests.at(-1).headers.get("X-CSRF-Token"), null);

    const viewer = {...session, role: "viewer"};
    const requestCount = requests.length;
    await assert.rejects(pinCandidate("incident", "connection", "gateway", "note", viewer), {status: 403});
    assert.equal(requests.length, requestCount);

    nextResponse = () => new Response(null, {status: 200});
    await pinCandidate("incident", "connection", "gateway", "note", session);
    const pin = requests.at(-1);
    assert.equal(new URL(pin.url).pathname, "/api/v1/incidents/incident/correlations/connection/pin");
    assert.equal(pin.headers.get("X-CSRF-Token"), gatewaySession.csrf_token);
    assert.equal(pin.headers.get("Authorization"), null);
    assert.deepEqual(await pin.json(), {gateway_connection_id: "gateway", note: "note"});

    nextResponse = () => new Response(null, {status: 204});
    await signOut(session);
    const logout = requests.at(-1);
    assert.equal(new URL(logout.url).pathname, "/auth/logout");
    assert.equal(logout.method, "POST");
    assert.equal(logout.headers.get("X-CSRF-Token"), gatewaySession.csrf_token);

    // A laptop clock well ahead of the gateway must not immediately expire a fresh session.
    nextResponse = () => Response.json(gatewaySession, {headers: {Date: "Mon, 31 Dec 2029 23:00:00 GMT"}});
    const remaining = sessionDeadline(await getSession(signal)) - Date.now();
    assert.ok(remaining > 3599000 && remaining <= 3600000);

    const originalWindow = globalThis.window;
    let reloads = 0;
    globalThis.window = {location: {reload() { reloads++; }}};
    try {
      nextResponse = () => requests.at(-1).method === "POST"
        ? new Response(null, {status: 403})
        : Response.json({...gatewaySession, csrf_token: "rotated"});
      for (const action of [() => signOut(session), () => pinCandidate("i", "c", "g", "note", session)]) {
        const start = requests.length;
        await assert.rejects(action(), {status: 403});
        assert.deepEqual(requests.slice(start).map(r => r.method), ["POST", "GET"]);
        assert.equal(new URL(requests.at(-1).url).pathname, "/auth/session");
      }
      assert.equal(reloads, 2);
    } finally {
      globalThis.window = originalWindow;
    }

    let expiryEvents = 0;
    const stop = watchUnauthorized(session, () => expiryEvents++);
    nextResponse = () => new Response(null, {status: 401});
    await assert.rejects(getSession(signal), {status: 401});
    await assert.rejects(listIncidents(signal, viewer), {status: 401});
    assert.equal(expiryEvents, 0);
    await assert.rejects(listIncidents(signal, session), {status: 401});
    assert.equal(expiryEvents, 1);
    stop();
  } finally {
    await vite.close();
    globalThis.fetch = originalFetch;
    globalThis.Request = OriginalRequest;
  }
});
