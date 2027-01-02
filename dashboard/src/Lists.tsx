import {Fragment, useState} from "react";
import {Link, useLoaderData} from "react-router-dom";
import {filterIncidents, historyStatus, includesText, type History, type Summary} from "./operations";
import {Badge, Filter, Heading, Icon, Page, Related, Search, Stamp} from "./WorkspaceUI";

export function Incidents() {
  const {items,total}=useLoaderData() as {items: Summary[];total:number};
  const [q,setQ]=useState(""), [severity,setSeverity]=useState(""), [status,setStatus]=useState(""), [endpoint,setEndpoint]=useState("");
  const filtered=filterIncidents(items,{q,severity,status,endpoint});
  const clear=()=>{setQ("");setSeverity("");setEndpoint("");setStatus("");};
  const active=q||severity||status||endpoint;
  return <>
    <Heading title="Incidents" description="Review detections, trace their evidence and investigate connections."/>
    {items.length<total && <p>Filters and breakdowns cover the latest {items.length} of {total} incidents.</p>}
    <div className="metrics">{([
      ["incidents","Total incidents",total],
      ["clock","Open",items.filter(i=>i.status==="open").length],
      ["bolt","Critical",items.filter(i=>i.severity==="critical").length],
      ["network","With ML flags",items.filter(i=>i.correlation_summary.ml_suspicious).length]
    ] as const).map(([icon,label,count])=><div key={label}><Icon name={icon} size={20}/><div>{label}<strong>{count}</strong></div></div>)}</div>
    <section className="records"><div className="toolbar">
      <Search value={q} set={setQ} hint="Search title, ID or technique"/>
      <Filter label="All severities" value={severity} set={setSeverity} options={["critical","high","medium","low"]}/>
      <Filter label="All endpoints" value={endpoint} set={setEndpoint} options={[...new Set(items.map(i=>i.endpoint_id))].sort()}/>
      <Filter label="All statuses" value={status} set={setStatus} options={["open","closed"]}/>
      {active && <button className="clear" onClick={clear}>Clear</button>}</div>
      <Page key={JSON.stringify([q,severity,endpoint,status])} items={filtered} empty="No incidents reported" clear={active?clear:undefined}
        columns={["Time (UTC)","Incident","Severity","Endpoint","Correlations","Status"]}
        render={i=><tr key={i.incident_id}>
          <td data-label="Time (UTC)"><Stamp value={i.detected_at_utc}/></td>
          <td data-label="Incident" className="subject"><Link to={"/incidents/"+encodeURIComponent(i.incident_id)}>{i.title || i.incident_id}</Link>
            <small>{i.technique_ids.join(" · ")}{i.technique_ids.length?" · ":""}{i.confidence} confidence</small></td>
          <td data-label="Severity"><Badge value={i.severity}/></td>
          <td data-label="Endpoint">{i.endpoint_id}<small>{i.os}</small></td>
          <td data-label="Correlations">{Object.entries(i.correlation_summary).filter(([,v])=>v).map(([key,v])=>
            <div key={key}>{v} {key.replaceAll("_"," ")}</div>)}{!Object.values(i.correlation_summary).some(Boolean) && "—"}</td>
          <td data-label="Status"><Badge value={i.status}/><small>{i.local_response_status?.replaceAll("_"," ")}</small></td>
        </tr>}/>
    </section>
  </>;
}

export function Responses() {
  const history = useLoaderData() as History[];
  const [q,setQ]=useState(""), [mode,setMode]=useState(""), [status,setStatus]=useState("");
  const [selected,setSelected]=useState<string>();
  const clear=()=>{setQ("");setMode("");setStatus("");};
  const active=q||mode||status;
  const filtered=history.filter(entry=>{
    const c=entry.command;
    return (!mode||(mode==="Dry run")===c.dry_run)
      && (!status || historyStatus(entry)===status)
      && includesText(q,c.command_id,c.incident_id,c.action.replaceAll("_"," "),c.endpoint_id,c.target_kind,
        c.requested_by,entry.result?.executor,...Object.values(c.params));
  });
  return <>
    <Heading title="Response history" description="Track gateway and endpoint commands from request to result."/>
    {import.meta.env.MODE==="demo" && <p className="demo-notice">Simulated history. All outcomes are examples, including live-mode commands. No actions were executed.</p>}
    {history.length===500 && <p>Showing the latest 500 commands.</p>}
    <section className="records"><div className="toolbar">
      <Search value={q} set={setQ} hint="Search action, target, ID or analyst"/>
      <Filter label="All modes" value={mode} set={setMode} options={["Dry run","Live"]}/>
      <Filter label="All outcomes" value={status} set={setStatus}
        options={[...new Set(history.map(historyStatus))]}/>
      {active && <button className="clear" onClick={clear}>Clear</button>}
    </div>
    <Page key={JSON.stringify([q,mode,status])} items={filtered} empty="No response commands recorded" clear={active?clear:undefined}
      columns={["Time (UTC)","Action / Target","Requested by","Mode","Outcome","Incident","Details"]}
      render={entry=>{
        const {command:c,result}=entry, id=c.command_id, expanded=selected===id;
        const outcome=historyStatus(entry);
        return <Fragment key={id}>
          <tr className={expanded?"expanded":""}>
            <td data-label="Time (UTC)"><Stamp value={c.created_utc}/></td>
            <td data-label="Action / Target"><b className="capitalize">{c.action.replaceAll("_"," ")}</b>
              <small>{c.endpoint_id || (c.params.dst_ip ? c.params.dst_ip+":"+c.params.dst_port : c.target_kind)}</small></td>
            <td data-label="Requested by">{c.requested_by}</td>
            <td data-label="Mode"><Badge value={c.dry_run?"simulation":"live"} label={c.dry_run?"Dry run":import.meta.env.MODE==="demo"?"Live example":"Live"}/></td>
            <td data-label="Outcome"><Badge value={outcome} label={outcome==="dry_run"?"Simulated":undefined}/>{result && <small>{result.executor}</small>}</td>
            <td data-label="Incident"><Related id={c.incident_id}/></td>
            <td data-label="Details"><button className="toggle" aria-label={"Inspect "+id} aria-expanded={expanded} onClick={()=>setSelected(expanded?undefined:id)}><Icon name="next"/></button></td>
          </tr>
          {expanded && <tr><td className="expanded-info" colSpan={7}>
            <b>{id}</b> · Command {c.status || "status unknown"} · {c.created_utc}
            <p>{result ? result.executor+" · "+result.executed_utc+" · "+result.status.replaceAll("_"," ") : "No execution result reported."}</p>
            <pre>{JSON.stringify({params:c.params, result:result?.detail},null,2)}</pre>
          </td></tr>}
        </Fragment>;
      }}/>
    </section>
  </>;
}
