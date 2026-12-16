import {useEffect, useState, type ReactNode} from "react";
import {fixtureMode, getSession, SessionError, signIn, signOut, type Session} from "./session";
import {watchUnauthorized} from "./api";

import {useCallback} from "react";

type Status =
  | {kind: "loading"}
  | {kind: "error"}
  | {kind: "signed-out"; expired?: boolean}
  | {kind: "signed-in"; session: Session};

function Login({expired, onSession}: {expired?: boolean; onSession: (session: Session) => void}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  return <main><section className="login"><h1>Sign in to NEXUS</h1>
    {expired && <p role="status">Your session ended. Sign in again to continue.</p>}
    <form onSubmit={async event => {
      event.preventDefault();
      if (busy) return;
      const form = event.currentTarget;
      const fields = new FormData(form);
      const password = String(fields.get("password") ?? "");
      form.reset();
      setBusy(true);
      setError("");
      try {
        onSession(await signIn(String(fields.get("username") ?? ""), password));
      } catch (failure) {
        setError(failure instanceof SessionError && failure.status === 401
          ? "Invalid username or password."
          : "Sign-in failed. Check the gateway connection and try again.");
      } finally {
        setBusy(false);
      }
    }}>
      <label>Username <input name="username" autoComplete="username" required/></label>
      <label>Password <input name="password" type="password" autoComplete="current-password" required/></label>
      <button disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
    </form>
    {error && <p role="alert">{error}</p>}
  </section></main>;
}

export function SessionGate({children}: {
  children: (session: Session | null, account: ReactNode, expire: () => void) => ReactNode;
}) {
  const [status, setStatus] = useState<Status>({kind: "loading"});
  const [attempt, setAttempt] = useState(0);
  const [leaving, setLeaving] = useState(false);
  const [logoutError, setLogoutError] = useState("");
  const session = status.kind === "signed-in" ? status.session : null;

  useEffect(() => {
    if (fixtureMode) return;
    const request = new AbortController();
    getSession(request.signal).then(
      restored => {
        if (!request.signal.aborted) setStatus({kind: "signed-in", session: restored});
      },
      failure => {
        if (request.signal.aborted) return;
        setStatus(failure instanceof SessionError && failure.status === 401
          ? {kind: "signed-out"} : {kind: "error"});
      },
    );
    return () => request.abort();
  }, [attempt]);

  const expire = useCallback(() => setStatus(current =>
    current.kind === "signed-in" && current.session === session
      ? {kind: "signed-out", expired: true} : current), [session]);

  useEffect(() => {
    if (!session) return;
    const stopWatching = watchUnauthorized(session, expire);
    const deadline = Date.parse(session.expires_utc);
    let timer: number;
    const checkExpiry = () => {
      window.clearTimeout(timer);
      const remaining = deadline - Date.now();
      if (remaining <= 0) expire();
      else timer = window.setTimeout(checkExpiry, Math.min(remaining, 2_147_483_647));
    };
    document.addEventListener("visibilitychange", checkExpiry);
    checkExpiry();
    return () => {
      stopWatching();
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", checkExpiry);
    };
  }, [session, expire]);

  if (fixtureMode) return children(null, null, expire);
  if (status.kind === "loading") return <main><p role="status">Checking session…</p></main>;
  if (status.kind === "error") return <main><section>
    <p role="alert">Unable to check your session. Check the gateway connection.</p>
    <button onClick={() => {setStatus({kind: "loading"}); setAttempt(value => value + 1);}}>Retry</button>
  </section></main>;
  if (status.kind === "signed-out" && leaving) return <main><p role="status">Signing out…</p></main>;
  if (status.kind === "signed-out") return <Login expired={status.expired}
    onSession={restored => {setLogoutError(""); setStatus({kind: "signed-in", session: restored});}}/>;

  const account = <div className="account">
    <span>{status.session.username} · {status.session.role}</span>
    <button disabled={leaving} onClick={async () => {
      if (leaving) return;
      setLeaving(true);
      setLogoutError("");
      try {
        await signOut(status.session);
        setStatus({kind: "signed-out"});
      } catch (failure) {
        if (failure instanceof SessionError && failure.status === 401) setStatus({kind: "signed-out"});
        else setLogoutError("Sign-out failed. Try again.");
      } finally {
        setLeaving(false);
      }
    }}>{leaving ? "Signing out…" : "Sign out"}</button>
    {logoutError && <span role="alert">{logoutError}</span>}
  </div>;
  return children(status.session, account, expire);
}
