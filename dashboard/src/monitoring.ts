import type {components} from "./schema";
import {includesText} from "./operations";

export type Endpoint = components["schemas"]["EndpointStatus"];

export function utcLabel(value?:string) {
  if (!value || !/(Z|[+-]\d\d:\d\d)$/.test(value) || !Number.isFinite(Date.parse(value))) return "Unknown";
  return new Date(value).toISOString().slice(0,19).replace("T"," ")+" UTC";
}

export function counter(stats: Record<string,unknown> | undefined, key:string) {
  const count=stats?.[key];
  return typeof count==="number" && Number.isSafeInteger(count) && count>=0 ? count : "—";
}

export const mode=(flag?:boolean)=>flag===true?"Dry run":flag===false?"Live":"Unknown";

export function matchesEndpoint(row:Endpoint, q:string, sensor:string, runMode:string) {
  return (!sensor || (row.sensor_status || "Unknown")===sensor)
    && (!runMode || mode(row.dry_run)===runMode)
    && includesText(q,row.endpoint_id,row.os,row.agent_version,...(row.ip_addresses??[]));
}
