import {useState} from "react";
import {useLoaderData} from "react-router-dom";
import type {loadMonitoring} from "./api";
import {counter, matchesEndpoint, mode, utcLabel, type Endpoint} from "./monitoring";
import {Badge, Filter, Heading, Icon, Page, Search} from "./WorkspaceUI";

type Data = Awaited<ReturnType<typeof loadMonitoring>>;

function unavailable(code:number) {
  if (code===404 || code===501) return "This gateway does not yet provide this information.";
  if (code===403) return "Your account cannot read this information.";
  return code ? "Unexpected gateway response (HTTP "+code+")." : "Could not read the gateway response.";
}

export function Inventory({rows}:{rows:Endpoint[]}) {
  const [q,setQ]=useState(""), [sensor,setSensor]=useState(""), [runMode,setMode]=useState("");
  const clear=()=>{setQ("");setSensor("");setMode("");};
  const filtered=rows.filter(row=>matchesEndpoint(row,q,sensor,runMode));
  const states=[...new Set(rows.map(row=>row.sensor_status || "Unknown"))].sort();
  return <section className="records inventory">
    <div className="inv-title"><h2>Sensor inventory</h2>
      {states.map(state=><Badge key={state} value={state}
        label={state+" · "+rows.filter(r=>(r.sensor_status || "Unknown")===state).length}/>)}</div>
    <div className="toolbar">
      <Search value={q} set={setQ} hint="Search endpoint, IP, OS or version"/>
      <Filter label="All sensors" value={sensor} set={setSensor} options={states}/>
      <Filter label="All modes" value={runMode} set={setMode} options={["Dry run","Live","Unknown"]}/>
      {(q||sensor||runMode) && <button className="clear" onClick={clear}>Clear</button>}
    </div>
    <Page key={JSON.stringify([q,sensor,runMode])} items={filtered} empty="No endpoints reported"
      clear={q||sensor||runMode?clear:undefined}
      columns={["Endpoint","IP address","Last heartbeat","Clock offset","Events per minute","Sensor","Mode","Agent"]}
      render={(e,index)=><tr key={e.endpoint_id??index}>
        <td data-label="Endpoint"><b>{e.endpoint_id||"Unknown"}</b><small>{e.os || "Unknown OS"}</small></td>
        <td data-label="IP address" className="ip">{e.ip_addresses?.length ? e.ip_addresses.map(ip=><div key={ip}>{ip}</div>) : "—"}</td>
        <td data-label="Last heartbeat"><time>{utcLabel(e.last_heartbeat_utc)}</time></td>
        <td data-label="Clock offset">{Number.isFinite(e.clock_offset_ms)?e.clock_offset_ms+" ms":"—"}</td>
        <td data-label="Events per minute">Not reported</td>
        <td data-label="Sensor"><Badge value={e.sensor_status||"Unknown"}/></td>
        <td data-label="Mode"><Badge value={e.dry_run===true?"simulation":e.dry_run===false?"live":"unknown"} label={mode(e.dry_run)}/></td>
        <td data-label="Agent">{e.agent_version||"—"}</td>
      </tr>}/>
  </section>;
}

export function Endpoints() {
  const {endpoints,health,stats}=useLoaderData() as Data;
  const gateway=health.data;
  const inventory=Array.isArray(endpoints.data) && endpoints.data.every(e=>e && typeof e==="object"
    && (e.ip_addresses==null || (Array.isArray(e.ip_addresses) && e.ip_addresses.every(ip=>typeof ip==="string"))))
    ? endpoints.data : undefined;
  return <>
    <Heading title="Endpoints" description="Review gateway totals, agent heartbeats and sensor health."/>
    <section className="gateway">
      <div className="gateway-info">
        <div><Icon name="pulse" size={21}/><h2>Gateway overview</h2>
          {gateway?.status && <Badge value={gateway.status}/>}</div>
        {gateway ? <p>Model <b>{gateway.model_version || "Unknown"}</b> · Server time <b>{utcLabel(gateway.server_time_utc)}</b></p> :
          <p role="status">Health unavailable. {unavailable(health.status)}</p>}
      </div>
      {stats.data ? <div className="totals">{([
        ["server","Endpoints","endpoints"],["incidents","Incidents","incidents"],["history","Response commands","commands"]
      ] as const).map(([icon,label,key])=><div key={key}><Icon name={icon} size={21}/><div>{label}<strong>{counter(stats.data,key)}</strong></div></div>)}</div>
        : <p className="missing" role="status">Totals unavailable. {unavailable(stats.status)}</p>}
    </section>
    {inventory ? <Inventory rows={inventory}/> :
      <section role="status"><h2>Endpoint inventory unavailable</h2>{unavailable(endpoints.status)}</section>}
    <p className="subtle">Sensor state comes from the last report. Use Refresh for a new snapshot. Missing readings appear as — or Unknown.</p>
  </>;
}
