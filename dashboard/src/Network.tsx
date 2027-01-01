import {Fragment, useState} from "react";
import {useLoaderData} from "react-router-dom";
import {alertSeries, blockPreview, canBlock, includesText, protocol, type Alert} from "./operations";
import {DryRunReview} from "./ResponsePanel";
import {Badge, Filter, Heading, Icon, Page, Related, Search, Stamp} from "./WorkspaceUI";
import type {Session} from "./session";

function Volume({alerts}:{alerts:Alert[]}) {
  const data=alertSeries(alerts);
  const [hover,setHover]=useState<number>();
  if(!data.length) return <div className="chart-empty">No timed alerts recorded</div>;
  const peak=Math.max(3,Math.ceil(Math.max(...data.map(d=>d.count))/3)*3);
  const index=hover ?? data.length-1;
  const active=data[index];
  const x=(i:number)=>i*600/23, y=(i:number)=>108-100*data[i].count/peak;
  const points=data.map((_,i)=>x(i)+","+y(i)).join(" ");
  const hour=(i:number)=>new Date(data[i].start).toISOString().slice(11,16);
  return <>
    <div className="chart-title"><h2>Alert volume</h2><span title="24 hourly buckets ending with the newest alert"><Icon name="clock" size={14}/>24 hours · UTC</span></div>
    <div className="plotread"><strong>{data.reduce((n,d)=>n+d.count,0)}</strong>alerts
      <span>{new Date(active.start).toLocaleDateString("en-GB",{day:"numeric",month:"short",timeZone:"UTC"})} · {hour(index)} · {active.count} {active.count===1?"alert":"alerts"}</span></div>
    <div className="plot">
      <div className="scale">{[3,2,1,0].map(n=><span key={n}>{peak*n/3}</span>)}</div>
      <svg viewBox="0 0 600 116" preserveAspectRatio="none" role="img" aria-label="Hourly counts ending with the newest alert"
        onMouseMove={e=>{const box=e.currentTarget.getBoundingClientRect();setHover(Math.min(23,Math.max(0,Math.round((e.clientX-box.left)*23/box.width))));}}
        onMouseLeave={()=>setHover(undefined)}>
        <defs><linearGradient id="area" x1="0" x2="0" y1="0" y2="1"><stop stopColor="#20b39c" stopOpacity=".34"/><stop offset="1" stopColor="#20b39c" stopOpacity=".02"/></linearGradient></defs>
        {[0,1,2,3].map(i=><path key={i} d={"M0 "+(8+i*100/3)+"h600"} stroke="#dbe4e8" strokeDasharray="4 4"/>)}
        <polygon fill="url(#area)" points={"0,108 "+points+" 600,108"}/>
        <polyline fill="none" stroke="#07967f" strokeWidth="2.5" strokeLinejoin="round" vectorEffect="non-scaling-stroke" points={points}/>
        <path d={"M"+x(index)+" 108V"+y(index)} stroke="#07967f" strokeDasharray="3 3"/>
        <circle cx={x(index)} cy={y(index)} r={4.5} fill="#07967f" stroke="white" strokeWidth="2"/>
      </svg>
      <div className="ticks">{[0,4,8,12,16,20,23].map(i=><span key={i}>{hour(i)}</span>)}</div>
    </div>
  </>;
}

function LinkStats({alerts}:{alerts:Alert[]}) {
  const linked=alerts.filter(a=>a.incident_id).length;
  const pct=alerts.length?linked/alerts.length*100:0;
  return <div className="links-card"><h2>Incident links</h2>
    <div className="split">
      <div className="ring" style={{background:alerts.length?"conic-gradient(#07967f "+pct+"%, #7266ce 0)":"#e3e9ed"}}>
        <div><strong>{alerts.length}</strong><span>Total alerts</span></div>
      </div>
      <div className="key">{[["Linked",linked],["Unlinked",alerts.length-linked]].map(([label,count])=>
        <div key={label}><span><i/>{label}</span><strong>{count}</strong></div>)}</div>
    </div>
  </div>;
}

function Score({flow}:{flow:Alert["flow"]}) {
  if(!flow?.ml) return <span className="subtle">Unscored</span>;
  const {score,label,threshold}=flow.ml;
  return <div className="score" title={"Threshold "+threshold+" · "+label}><strong>{score.toFixed(3)}</strong>
    <span className="meter"><i style={{width:100*score+"%",background:label==="suspicious"?"#eb7952":"#07967f"}}/></span></div>;
}

export function Network({session}:{session:Session|null}) {
  const alerts=useLoaderData() as Alert[];
  const [q,setQ]=useState(""), [linked,setLinked]=useState(""), [proto,setProto]=useState("");
  const [selected,setSelected]=useState<string>();
  const filtered=alerts.filter(a=> (!linked || (linked==="Linked")===!!a.incident_id)
    && (!proto || (a.flow && protocol(a.flow.protocol)===proto))
    && includesText(q,a.alert_id,a.incident_id,a.flow?.src_ip,a.flow?.dst_ip,a.flow?.src_port,a.flow?.dst_port,
       a.flow?.flow_id,a.flow?.application_name,a.flow?.ml?.label,a.flow?.ml?.model_version));
  const clear=()=>{setQ("");setLinked("");setProto("");};
  const active=q||linked||proto;
  return <>
    <Heading title="Network alerts" description="Inspect gateway flows, model scores and linked incidents."/>
    {alerts.length===500 && <p>Showing the latest 500 alerts. Counts and charts cover this sample.</p>}
    {alerts.length>0 && <div className="charts"><div><Volume alerts={alerts}/></div><LinkStats alerts={alerts}/></div>}
    <section className="records responses">
      <div className="toolbar">
        <Search value={q} set={setQ} hint="Search IP, port, alert or model"/>
        <Filter label="All protocols" value={proto} set={setProto} options={[...new Set(alerts.flatMap(a=>a.flow?[protocol(a.flow.protocol)]:[]))]}/>
        <Filter label="All links" value={linked} set={setLinked} options={["Linked","Unlinked"]}/>
        {active && <button className="clear" onClick={clear}>Clear</button>}
      </div>
      <DryRunReview session={session}>{choose=>
        <Page key={JSON.stringify([q,linked,proto])} items={filtered} columns={["Time (UTC)","Source","Destination","Protocol","ML score","Incident","Details"]}
          empty="No network alerts recorded" clear={active?clear:undefined}
          render={(a,i)=>{
            const f=a.flow, id=a.alert_id??f?.flow_id??"row-"+i, expanded=selected===id;
            return <Fragment key={id}><tr className={expanded?"expanded":""}>
              <td data-label="Time (UTC)"><Stamp value={a.created_utc}/></td>
              <td data-label="Source" className="ip">{f?<>{f.src_ip}<small>Port {f.src_port}</small></>:"—"}</td>
              <td data-label="Destination" className="ip">{f?<>{f.dst_ip}<small>Port {f.dst_port}</small></>:"—"}</td>
              <td data-label="Protocol">{f?<Badge value={protocol(f.protocol)}/>:"—"}</td>
              <td data-label="ML score"><Score flow={f}/><small>{f?.ml?.label}</small></td>
              <td data-label="Incident"><Related id={a.incident_id}/></td>
              <td data-label="Details"><button className="toggle" aria-expanded={expanded} aria-label={"Inspect "+id} onClick={()=>setSelected(expanded?undefined:id)}><Icon name="next"/></button></td>
            </tr>
            {expanded && <tr><td className="expanded-info" colSpan={7}>
              <b>{id}</b> · {a.gateway_connection_id || "No connection ID"}
              {f?<><p>{f.flow_id} · {f.application_name || "Unknown application"} · {f.capture_interface} · {f.features.in_pkts+f.features.out_pkts} packets · {f.features.in_bytes+f.features.out_bytes} bytes · {f.features.flow_duration_ms} ms</p>
                {f.ml && <p>{f.ml.model_version} · Raw score {f.ml.score} · Threshold {f.ml.threshold} · {f.ml.label}</p>}
                {session?.role==="responder" && (canBlock(f)?
                  <button className="btn primary" onClick={()=>choose(blockPreview(a,session))}><Icon name="stop"/>Preview destination block · dry run</button>:
                  <p>Only IPv4 TCP or UDP destinations with a valid port support this action.</p>)}
              </>:<p>The gateway did not include the flow for this alert.</p>}
            </td></tr>}
            </Fragment>;
          }}/>
      }</DryRunReview>
    </section>
  </>;
}
