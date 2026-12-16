import createClient from "openapi-fetch";
import type { paths } from "./schema";
import { fixtureMode, SessionError, type Session } from "./session";

import { checkAfterForbidden } from "./session";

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

export async function listIncidents(signal: AbortSignal, session: Session | null) {
  const { data, response } = await client.GET("/incidents", { signal });
  checkSession(response, session);
  if (!data) throw new Response(null, { status: response.status, statusText: response.statusText });
  return data;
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
