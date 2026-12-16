import type {createBrowserRouter} from "react-router-dom";
import {getSession, SessionError, type Session} from "./session";

type Router = ReturnType<typeof createBrowserRouter>;

// Treat events as invalidations. Always read the current route from the API.
export function subscribe(router: Router, session: Session, report: (status: string) => void, expire: () => void) {
  let source: EventSource;
  let refresh: ReturnType<typeof setTimeout> | undefined;
  let retry: ReturnType<typeof setTimeout> | undefined;
  let checking: AbortController | undefined;
  let stopped = false;

  function schedule() {
    if (stopped || refresh !== undefined) return;
    refresh = setTimeout(() => {
      refresh = undefined;
      const {navigation, revalidation} = router.state;
      if (navigation.state !== "idle" || revalidation !== "idle") schedule();
      else router.revalidate();
    }, 250);
  }

  function receive(event: Event) {
    if (!(event instanceof MessageEvent)) return;
    let data;
    try { data = JSON.parse(event.data); } catch { return; }
    if (data?.type !== event.type || typeof data.id !== "string" || !data.id) return;
    const id = router.state.matches.at(-1)?.params.id;
    if (id && event.type.startsWith("incident.") && id !== data.id) return;
    // Alert and response event IDs are not incident IDs.
    schedule();
  }

  function stop() {
    stopped = true;
    source.close();
    checking?.abort();
    clearTimeout(refresh);
    clearTimeout(retry);
  }

  async function recover() {
    if (stopped || checking || retry !== undefined) return;
    report("Reconnecting…");
    const request = new AbortController();
    checking = request;
    try {
      const current = await getSession(request.signal);
      if (!stopped && (current.csrf_token !== session.csrf_token ||
          current.username !== session.username || current.role !== session.role)) {
        stop();
        expire();
      }
    } catch (error) {
      if (!stopped && error instanceof SessionError && error.status === 401) {
        stop();
        expire();
      }
    } finally {
      checking = undefined;
      // Native EventSource retries transient errors, but stops on some HTTP errors.
      if (!stopped && source.readyState === 2) {
        retry = setTimeout(() => { retry = undefined; connect(); }, 5000);
      }
    }
  }

  function connect() {
    report("Connecting…");
    source = new EventSource("/api/v1/stream");
    source.addEventListener("open", () => {
      if (stopped) return;
      report("Live");
      schedule(); // Cover changes missed during initial loading or a disconnect.
    });
    source.addEventListener("error", recover);
    for (const name of ["incident.created", "incident.updated", "network_alert.created", "response.updated"]) {
      source.addEventListener(name, receive);
    }
  }
  connect();
  return stop;
}
