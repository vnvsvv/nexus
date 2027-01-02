import {createContext, useContext, useLayoutEffect, useEffect, useState, type ReactNode} from "react";
import { createRoot } from "react-dom/client";
import { useLocation, createBrowserRouter, RouterProvider, Link, NavLink, Outlet, Navigate, useLoaderData, useRouteError, isRouteErrorResponse } from "react-router-dom";
import { getIncident, loadMonitoring, listAlerts, listResponses, listIncidents } from "./api";
import {Intelligence} from "./Intelligence";
import { IncidentGraph, Connections } from "./IncidentEvidence";
import {subscribe} from "./live";
import {SessionGate} from "./SessionGate";
import {type Session} from "./session";
import "./style.css";
import {ResponsePanel} from "./ResponsePanel";

import {Incidents, Responses} from "./Lists";
import {Network} from "./Network";
import {Icon} from "./WorkspaceUI";
import {evidenceFile} from "./operations";
import {Endpoints} from "./Endpoints";
import "./workspace.css";
import "./monitoring.css";
import {Walkthrough, Techniques} from "./Walkthrough";

function ErrorView({ detail = false }: { detail?: boolean }) {
  const error = useRouteError();
  return <section><h1>{detail && isRouteErrorResponse(error) && error.status === 404 ? "Incident not found" : "Unable to load this page"}</h1>
    <p>Check the address and the API connection.</p><Link to="/incidents">Incident list</Link> · <button onClick={() => location.reload()}>Retry</button></section>;
}

function download(view: Awaited<ReturnType<typeof getIncident>>) {
  const file = evidenceFile(view);
  const url = URL.createObjectURL(new Blob([file.json], {type:"application/json"}));
  const link = document.createElement("a");
  link.href = url;
  link.download = file.name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const Identity = createContext<ReactNode>(null);
function Frame() {
  const {pathname} = useLocation();
  useLayoutEffect(() => {
    const page = pathname === "/endpoints" ? "Endpoints" : pathname === "/network" ? "Network alerts" : pathname === "/responses" ? "Response history" : "Incidents";
    document.title = "NEXUS · " + page;
    window.scrollTo(0, 0);
  }, [pathname]);
  return <>
    <div className="topbar"><div className="bar">
      <Link className="brand" to="/incidents">
        <svg width="32" height="32" viewBox="0 0 32 32" fill="currentColor" aria-hidden>
          <path d="M2 28V4h6l16 16V4h6v24h-6L8 12v16Z"/>
          <path opacity=".55" d="M12 4h8v8ZM20 28h-8v-8Z"/>
        </svg>NEXUS
      </Link>
      <nav aria-label="Workspace">
        <NavLink to="/incidents"><Icon name="incidents"/>Incidents</NavLink>
        <NavLink to="/network"><Icon name="network"/>Network alerts</NavLink>
        <NavLink to="/endpoints"><Icon name="server"/>Endpoints</NavLink>
        <NavLink to="/responses"><Icon name="history"/>Response history</NavLink>
      </nav>
      <div className="identity">{useContext(Identity)}</div>
    </div></div>
    <main><Outlet/></main>
  </>;
}

function Detail({session}: {session: Session | null}) {
  const view = useLoaderData() as Awaited<ReturnType<typeof getIncident>>;
  const {incident} = view;
  const events = [...incident.evidence].sort((a,b) => a.event.timestamp_utc.localeCompare(b.event.timestamp_utc));
  return <><div className="detailActions"><Link to="/incidents"><Icon name="back"/>Incidents</Link>
    <button className="btn" onClick={()=>download(view)}><Icon name="download"/>Export JSON</button></div>
    <h1 className="title">{incident.title || incident.incident_id}</h1>
    <div className="meta"><strong>{incident.severity} severity</strong><span>{incident.status}</span><span>{incident.confidence} confidence</span></div>
    <p>{incident.endpoint_id} · {incident.os} · {incident.detected_at_utc}</p>
    <Techniques ids={incident.technique_ids}/>
    <Walkthrough key={"tour-"+incident.incident_id}/>
    <IncidentGraph {...view}/><section><h2>Evidence timeline</h2>{events.length === 0 && <p>No events recorded.</p>}
      {events.map(e => <div className="row" key={e.event_id}><time>{e.event.timestamp_utc.slice(11)} </time><div><b>{e.event.event_type.replaceAll("_"," ")}</b> · {e.role}<p>{e.event.file?.path || e.event.command_line || e.event.binary || e.event_id}</p></div></div>)}</section>
    <Connections {...view} session={session}/>
    <Intelligence entries={view.server.enrichment}/>
    <section><h2>Evidence gaps</h2>{incident.gaps.length ? incident.gaps.map((g,i) => <p key={i}><b>{g.code}</b> · {g.message}</p>) : <p>No gaps recorded.</p>}</section>
    <ResponsePanel key={incident.incident_id} view={view} session={session}/>
    <details><summary>Full incident record</summary><pre>{JSON.stringify(view,null,2)}</pre></details></>;
}

function Workspace({session, account, expire}: {session: Session | null; account: ReactNode; expire: () => void}) {
  const [status, setStatus] = useState("");
  const [router, setRouter] = useState<ReturnType<typeof createBrowserRouter>>();
  useEffect(() => {
    const incidentRouter = createBrowserRouter([{element:<Frame/>, children:[
      {path: "/", element: <Navigate replace to="/incidents"/>},
      {path: "incidents", loader: ({request}) => listIncidents(request.signal, session), element: <Incidents/>, errorElement: <ErrorView/>},
      {path: "incidents/:id", loader: ({params, request}) => getIncident(params.id!, request.signal, session), element: <Detail session={session}/>, errorElement: <ErrorView detail/>},
      {path: "network", loader: ({request}) => listAlerts(request.signal,session), element:<Network session={session}/>, errorElement:<ErrorView/>},
      {path: "endpoints", loader: ({request}) => loadMonitoring(request.signal,session), element:<Endpoints/>, errorElement:<ErrorView/>},
      {path: "responses", loader: ({request}) => listResponses(request.signal,session), element:<Responses/>, errorElement:<ErrorView/>},
      {path: "*", element:<section><h1>Page not found</h1><Link to="/incidents">Return to incidents</Link></section>},
    ]}], {basename: import.meta.env.BASE_URL});
    setRouter(incidentRouter);
    const stop = session && subscribe(incidentRouter, session, setStatus, expire);
    return () => { stop?.(); incidentRouter.dispose(); };
  }, [session, expire]);

  const loading = <main role="status">Loading workspace…</main>;
  const identity = import.meta.env.MODE === "demo"
    ? <><span className="demo">Demo data</span><span className="avatar" title="Demo responder">DR</span></>
    : <><span role="status">{session ? status : "Fixture data"}</span>{account}</>;
  return <Identity.Provider value={identity}>
    {router ? <RouterProvider router={router} fallbackElement={loading}/> : loading}
  </Identity.Provider>;
}

createRoot(document.getElementById("root")!).render(
  <SessionGate>{(session, account, expire) => <Workspace session={session} account={account} expire={expire}/>}</SessionGate>,
);
