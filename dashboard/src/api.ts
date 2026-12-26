import createClient from "openapi-fetch";
import type { components, paths } from "./schema";
import { checkAfterForbidden, fixtureMode, SessionError, type Session } from "./session";

const client = createClient<paths>({
  baseUrl: "/api/v1",
  credentials: "same-origin",
});

const unauthorized = new EventTarget();

export function watchUnauthorized(session: Session, onExpired: () => void) {
  const listener = (event: Event) => {
    if ((event as CustomEvent<Session>).detail === session) onExpired();
  };
  unauthorized.addEventListener("unauthorized", listener);
  return () => unauthorized.removeEventListener("unauthorized", listener);
}

function checkSession(response: Response, session: Session | null) {
  if (response.status === 401 && session) {
    unauthorized.dispatchEvent(new CustomEvent("unauthorized", {detail: session}));
  }
}

// A gateway may roll out these routes independently. Preserve successful panels.
export async function loadMonitoring(signal: AbortSignal, session: Session | null) {
  async function read<T>(request: Promise<{response: Response; data?: T}>) {
    try {
      const {response,data}=await request;
      checkSession(response,session);
      return {status:response.status,data};
    } catch (error) {
      if (signal.aborted) throw error;
      return {status:0,data:undefined};
    }
  }

  const [endpoints,stats,health]=await Promise.all([
    read(client.GET("/endpoints",{signal})),
    read(client.GET("/stats",{signal})),
    read(client.GET("/health",{signal})),
  ]);
  return {endpoints,stats,health};
}

export async function listIncidents(signal: AbortSignal, session: Session | null) {
  const items: components["schemas"]["IncidentSummary"][] = [];
  const seen = new Set<string>();
  // Keep the search index bounded even during rapid SSE revalidation.
  let total = 0, offset = 0;
  do {
    const {data, response} = await client.GET("/incidents", {
      signal, params: {query: {limit: 500, offset}},
    });
    checkSession(response, session);
    if (!data) throw new Response(null, {status: response.status});
    total = data.total;
    const before = items.length;
    for (const item of data.items) {
      if (seen.has(item.incident_id)) continue;
      seen.add(item.incident_id);
      items.push(item);
    }
    if (before === items.length) break;
    offset += data.items.length;
  } while (offset < total && offset < 2500);
  return {items, total};
}

export async function listAlerts(signal: AbortSignal, session: Session | null) {
  const {data, response} = await client.GET("/network/alerts", {signal, params:{query:{limit:500}}});
  checkSession(response, session);
  if (!data) throw new Response(null, {status: response.status});
  return data;
}

export async function listResponses(signal: AbortSignal, session: Session | null) {
  const {data, response} = await client.GET("/response/commands", {signal, params:{query:{limit:500}}});
  checkSession(response, session);
  if (!data) throw new Response(null, {status: response.status});
  return data.flatMap(({command,result}) => command ? [{command, result}] : [])
    .sort((a,b) => Date.parse(b.command.created_utc) - Date.parse(a.command.created_utc));
}


export async function getIncident(id: string, signal: AbortSignal, session: Session | null) {
  const { data, response } = await client.GET("/incidents/{incident_id}", {
    params: { path: { incident_id: id } }, signal,
  });
  checkSession(response, session);
  if (!data) throw new Response(null, { status: response.status, statusText: response.statusText });
  return data;
}

export async function pinCandidate(incident: string, connection: string, gateway: string, note: string, session: Session | null) {
  if (!fixtureMode && session?.role !== "responder") throw new SessionError(403);
  const {response} = await client.POST("/incidents/{incident_id}/correlations/{connection_id}/pin", {
    parseAs: "text",
    params: {path: {incident_id: incident, connection_id: connection}},
    body: {gateway_connection_id: gateway, note},
    headers: session ? {"X-CSRF-Token": session.csrf_token} : undefined,
  });
  checkSession(response, session);
  if (response.status === 403 && session) await checkAfterForbidden(session);
  if (!response.ok) throw new SessionError(response.status);
}

export async function sendDryRun(body: components["schemas"]["response_command.schema"], session: Session) {
  if (session.role !== "responder" || body.dry_run !== true) throw new SessionError(403);
  const {response, data, error} = await client.POST("/response/commands", {
    body, headers: {"X-CSRF-Token": session.csrf_token},
  });
  checkSession(response, session);
  if (response.status === 403 && !fixtureMode) await checkAfterForbidden(session);
  if (response.status === 503) throw new Error("Response commands are disabled on this server.");
  if (!response.ok) {
    const problem = error as components["schemas"]["Error"] | undefined;
    const details = Array.isArray(problem?.details) ? problem.details.filter(d => typeof d === "string") : [];
    throw new Error(["HTTP " + response.status, problem?.error, ...details].filter(Boolean).join(" · "));
  }
  if (response.status !== 201 || !data?.command_id || typeof data.dry_run !== "boolean") {
    throw new Error("Unexpected receipt. Check response history before trying again.");
  }
  return data;
}
