// The browser session endpoints are documented in server/README.md.
export type Session = {
  username: string;
  role: "viewer" | "responder";
  csrf_token: string;
  expires_utc: string;
};

export const fixtureMode = __NEXUS_FIXTURE_MODE__;

export class SessionError extends Error {
  constructor(readonly status: number) {
    super(`Session request failed (HTTP ${status}).`);
  }
}

export function loginFailure(error: unknown) {
  if (error instanceof SessionError) {
    if (error.status === 401) return "Invalid username or password.";
    if (error.status === 403) return "Sign-in blocked. Ask the gateway administrator to add this site's origin to NEXUS_ALLOWED_ORIGINS.";
  }
  return "Sign-in failed. Check the gateway connection and try again.";
}

async function authRequest(path: string, options?: RequestInit) {
  const response = await fetch("/auth/" + path, {
    ...options, credentials: "same-origin", cache: "no-store",
  });
  if (!response.ok) throw new SessionError(response.status);
  return response;
}

// Use the gateway clock for the initial lifetime when an HTTP Date is available.
const deadlines = new WeakMap<Session, number>();
export function sessionDeadline(session: Session) {
  return deadlines.get(session) ?? Date.parse(session.expires_utc);
}

async function readSession(response: Response): Promise<Session> {
  const value: Partial<Session> | null = await response.json();
  if (!value || typeof value.username !== "string" ||
      (value.role !== "viewer" && value.role !== "responder") ||
      typeof value.csrf_token !== "string" || !value.csrf_token ||
      typeof value.expires_utc !== "string" || !Number.isFinite(Date.parse(value.expires_utc))) {
    throw new Error("Invalid gateway session.");
  }
  const session = {
    username: value.username, role: value.role,
    csrf_token: value.csrf_token, expires_utc: value.expires_utc,
  };
  const serverTime = Date.parse(response.headers.get("Date") ?? "");
  if (Number.isFinite(serverTime)) {
    deadlines.set(session, Date.now() + (Date.parse(session.expires_utc) - serverTime));
  }
  return session;
}

export async function getSession(signal: AbortSignal) {
  return readSession(await authRequest("session", {signal}));
}

export async function signIn(username: string, password: string) {
  return readSession(await authRequest("login", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({username, password}),
  }));
}

// Another tab may have replaced the session. Never replay a write as a different analyst.
export async function checkAfterForbidden(previous: Session) {
  try {
    const current = await getSession(AbortSignal.timeout(5000));
    if (current.csrf_token !== previous.csrf_token || current.username !== previous.username ||
        current.role !== previous.role) window.location.reload();
  } catch (failure) {
    if (failure instanceof SessionError && failure.status === 401) window.location.reload();
    // Preserve the original 403 when the session check is unavailable.
  }
}

export async function signOut(session: Session) {
  try {
    await authRequest("logout", {
      method: "POST",
      headers: {"X-CSRF-Token": session.csrf_token},
    });
  } catch (failure) {
    if (failure instanceof SessionError && failure.status === 403) await checkAfterForbidden(session);
    throw failure;
  }
}
