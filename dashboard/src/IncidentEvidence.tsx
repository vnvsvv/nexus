import { useState } from "react";
import { useRevalidator } from "react-router-dom";
import { Background, Controls, Position, ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { pinCandidate } from "./api";
import {fixtureMode, SessionError, type Session} from "./session";
import type { components } from "./schema";

type View = components["schemas"]["server_incident_view.schema"];
type Host = View["incident"]["connections"][number];
const destination = (c: Host) => `net:${c.dst_ip}:${c.dst_port}/${c.protocol}`;

export function IncidentGraph({incident, server}: View) {
  const nodes = new Map<string, Node>();
  const edges: Edge[] = [];
  const heights = new Map<number, number>();
  function add(id: string, label: string, column: number, className = "") {
    if (nodes.has(id)) return;
    const row = heights.get(column) ?? 0;
    heights.set(column, row + 1);
    nodes.set(id, {id, data: {label}, className, position: {x: column * 320, y: row * 120},
      sourcePosition: Position.Right, targetPosition: Position.Left});
  }
  function edge(from: string, to: string, label: string, basis?: string, note?: string | null) {
    edges.push({id: String(edges.length), source: from, target: to, label,
      ariaLabel: [from, label, to, basis, note].filter(Boolean).join(" "), data: {note},
      style: {stroke: "#426461", strokeDasharray: basis === "inferred" ? "6 4" : undefined}});
  }
  for (const p of incident.process_nodes) {
    const root = p.process_instance_id === incident.root_process_instance_id;
    add(p.process_instance_id, `${root ? "Root · " : ""}${p.binary} (PID ${p.pid})`,
      root ? 0 : 1, [root && "graph-root", p.placeholder && "graph-placeholder"].filter(Boolean).join(" "));
  }
  for (const r of incident.relationships) {
    add(r.from, r.from, 1);
    add(r.to, r.to, 2);
    edge(r.from, r.to, r.type, r.basis, r.note);
  }
  for (const e of server.network_evidence) {
    const id = e.gateway_connection.gateway_connection_id;
    const verdicts = Array.from(new Set((e.flows ?? []).flatMap(f => f.ml ?
      [`${f.ml.label} · ${f.ml.score} · ${f.ml.model_version}`] : [])));
    add(id, [id, ...verdicts].join("\n"), 3);
  }
  for (const c of incident.connections) {
    const target = destination(c);
    add(target, target, 2);
    const match = server.correlations.find(r => r.connection_id === c.connection_id);
    if (match?.state === "matched" && match.gateway_connection_id) {
      add(match.gateway_connection_id, match.gateway_connection_id, 3);
      edge(target, match.gateway_connection_id, "NETWORK_FLOW", match.basis, match.note);
    }
  }
  const [note, setNote] = useState("");
  return <section data-step="graph"><h2>Incident graph</h2><p>Solid = observed, dashed = inferred.</p>
    {nodes.size ? <div className="incident-graph"><ReactFlow nodes={[...nodes.values()]} edges={edges}
      fitView minZoom={0.1} nodesDraggable={false} nodesConnectable={false}
      onEdgeMouseEnter={(_, e) => setNote(String(e.data?.note ?? ""))}
      onEdgeMouseLeave={() => setNote("")} onEdgeClick={(_, e) => setNote(String(e.data?.note ?? ""))}>
      <Background/><Controls showInteractive={false}/></ReactFlow>{note && <output>{note}</output>}</div> : <p>No graph evidence recorded.</p>}
  </section>;
}

function PinForm({incident, connection, candidates, session}: {incident: string; connection: string; session: Session | null;
  candidates: NonNullable<View["server"]["correlations"][number]["candidates"]>}) {
  const [choice, setChoice] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const router = useRevalidator();
  return <form onSubmit={async event => {
    event.preventDefault();
    if (!note.trim() || !choice || busy) return;
    setBusy(true); setError("");
    try {
      await pinCandidate(incident, connection, choice, note.trim(), session);
      router.revalidate();
    } catch (failure) {
      if (failure instanceof SessionError && failure.status === 403) {
        setError("The gateway denied this pin. Check your role and sign in again if needed.");
      } else if (!(failure instanceof SessionError && failure.status === 401 && session)) {
        setError(failure instanceof SessionError ? `Pin failed (HTTP ${failure.status}).` : "Unable to reach the gateway.");
      }
    }
    finally { setBusy(false); }
  }}>
    <label>Candidate <select required value={choice} onChange={e => setChoice(e.target.value)}>
      <option value="">Choose a gateway connection</option>
      {candidates.map(c => <option key={c.gateway_connection_id} value={c.gateway_connection_id}>{c.gateway_connection_id} · score {c.score}</option>)}
    </select></label> <label>Analyst note <input required value={note} onChange={e => setNote(e.target.value)}/></label>
    <button disabled={busy || router.state === "loading" || !choice || !note.trim()}>Pin</button>
    {error && <p role="alert">{error}</p>}
  </form>;
}

export function Connections({incident, server, session}: View & {session: Session | null}) {
  const mayPin = fixtureMode || session?.role === "responder";
  const hasScore=incident.connections.some(c=> {
    const match=server.correlations.find(r=>r.connection_id===c.connection_id);
    return server.network_evidence.some(e=>e.gateway_connection.gateway_connection_id===match?.gateway_connection_id && e.flows?.some(f=>f.ml));
  });
  return <section data-step="connections"><h2>Connections</h2>{!incident.connections.length && <p>No host connections recorded.</p>}
    {incident.connections.map(c => {
      const r = server.correlations.find(row => row.connection_id === c.connection_id);
      const evidence = server.network_evidence.find(e => e.gateway_connection.gateway_connection_id === r?.gateway_connection_id);
      const g = evidence?.gateway_connection;
      return <article key={c.connection_id}><h3>{c.src_ip}:{c.src_port} → {c.dst_ip}:{c.dst_port}</h3>
        <p>{c.connection_id} · {c.protocol} · {r?.state ?? "No correlation recorded"} {r?.score != null && `· score ${r.score}`}</p>
        {r?.basis} {r?.note}
        {r?.state === "pending" && <p>Waiting for gateway correlation.</p>}
        {r?.state === "unmatched" && <p>No matching gateway connection was found.</p>}
        {r?.state === "ambiguous" && (r.candidates?.length ? <>
          {mayPin ? <PinForm key={incident.incident_id} incident={incident.incident_id}
            connection={c.connection_id} candidates={r.candidates} session={session}/>
            : <ul>{r.candidates.map(candidate => <li key={candidate.gateway_connection_id}>
              {candidate.gateway_connection_id} · score {candidate.score}
            </li>)}</ul>}
        </> : <p>No candidates supplied.</p>)}
        {r?.state === "matched" && !g && <p>Gateway record unavailable: {r.gateway_connection_id}</p>}
        {g && <><h4>{g.gateway_connection_id}</h4><p>{g.first_seen_utc} → {g.last_seen_utc ?? "ongoing"}</p>
          <p>Original: {g.bytes_orig ?? "—"} bytes / {g.packets_orig ?? "—"} packets · Reply: {g.bytes_reply ?? "—"} bytes / {g.packets_reply ?? "—"} packets</p></>}
        {evidence?.flows?.map(f => <div key={f.flow_id}><h4>{f.application_name || f.flow_id}</h4>
          <p>{f.src_ip}:{f.src_port} → {f.dst_ip}:{f.dst_port}</p>
          {f.ml && <p data-step="prediction"><b>{f.ml.label}</b> · Raw score {f.ml.score} · Threshold {f.ml.threshold} · {f.ml.model_version}</p>}
          <details><summary>Flow features · {f.feature_version}</summary><pre>{JSON.stringify(f.features, null, 2)}</pre></details></div>)}
      </article>;
    })}{!hasScore && <p data-step="prediction">No model verdict reported for these connections.</p>}</section>;
}
