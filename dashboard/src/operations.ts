import type {components} from "./schema";
import type {Session} from "./session";

type Schemas = components["schemas"];
export type Alert = Schemas["NetworkAlert"];
export type Summary = Schemas["IncidentSummary"];
export type Command = Schemas["response_command.schema"];
type StoredEntry = Schemas["server_incident_view.schema"]["server"]["response_history"][number];
export type History = Pick<StoredEntry, "command"> & Partial<Pick<StoredEntry, "result">>;

export function historyStatus({command, result}: History) {
  if (result) return result.status;
  return command.status === "delivered" ? "delivered, no result" : command.status ?? "unreported";
}

export const includesText = (query: string, ...parts: unknown[]) =>
  parts.join(" ").toLowerCase().includes(query.trim().toLowerCase());

export function filterIncidents(items: Summary[], f: {q:string; endpoint:string; severity:string; status:string}) {
  return items.filter(i => (!f.endpoint || i.endpoint_id === f.endpoint)
    && (!f.severity || i.severity === f.severity)
    && (!f.status || i.status === f.status)
    && includesText(f.q, i.title, i.incident_id, i.endpoint_id, i.os, ...i.technique_ids));
}

export function evidenceFile(view: Schemas["server_incident_view.schema"]) {
  const {incident_id,incident_version} = view.incident;
  return {name: incident_id.replace(/[^\w.-]/g,"_") + "-v" + incident_version + ".json",
    json: JSON.stringify(view, null, 2)};
}

export function protocol(n: number) {
  return n === 6 ? "TCP" : n === 17 ? "UDP" : n === 1 ? "ICMP" : "IP " + n;
}

export function canBlock(flow: Alert["flow"]) {
  return !!flow && (flow.protocol === 6 || flow.protocol === 17)
    && Number.isInteger(flow.dst_port) && flow.dst_port > 0 && flow.dst_port <= 65535
    && flow.dst_ip.split(".").length === 4
    && flow.dst_ip.split(".").every(x => /^(0|[1-9]\d{0,2})$/.test(x) && Number(x) <= 255);
}

export function blockPreview({flow, incident_id}: Alert, session: Session | null): Command {
  if (session?.role !== "responder" || !flow || !canBlock(flow)) throw new Error("Unavailable destination.");
  return {
    command_id: "cmd-" + crypto.randomUUID(), requested_by: "user:" + session.username,
    ...(incident_id ? {incident_id} : {}), created_utc: new Date().toISOString(),
    dry_run: true, action: "block_destination", target_kind: "gateway",
    params: {protocol: flow.protocol === 6 ? "TCP" : "UDP", dst_ip: flow.dst_ip, dst_port: flow.dst_port}
  };
}

// Anchor at the latest observed hour so historical exports are labelled correctly.
export function alertSeries(alerts: Alert[]) {
  const hour = 3600000;
  const times = alerts.map(a => Date.parse(a.created_utc ?? "")).filter(Number.isFinite);
  if (!times.length) return [];
  const last = Math.floor(Math.max(...times) / hour);
  return Array.from({length:24}, (_,i) => {
    const start = (last - 23 + i) * hour;
    return {start, count: times.filter(t => t >= start && t < start + hour).length};
  });
}
