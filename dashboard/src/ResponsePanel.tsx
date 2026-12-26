import {useEffect, useRef, useState} from "react";
import {useRevalidator} from "react-router-dom";
import {sendDryRun} from "./api";
import type {components} from "./schema";
import type {Session} from "./session";
import "./response.css";
import {historyStatus} from "./operations";
export {historyStatus} from "./operations";

type Command = components["schemas"]["response_command.schema"];
type View = components["schemas"]["server_incident_view.schema"];
type Incident = View["incident"];
type Props = {view: View; session: Session | null};
type Choice =
  | {action: "terminate_process"; process: Incident["process_nodes"][number]}
  | {action: "block_connection" | "block_destination"; connection: Incident["connections"][number]}
  | {action: "unblock"; block: Command};

export function makePreview(incident: Incident, session: Session, choice: Choice): Command {
  if (session.role !== "responder") throw new Error("Responder required.");
  const command: Command = {
    command_id: "cmd-" + crypto.randomUUID(), incident_id: incident.incident_id,
    requested_by: "user:" + session.username, created_utc: new Date().toISOString(),
    dry_run: true, target_kind: "gateway", action: choice.action, params: {},
  };
  if (choice.action === "terminate_process") {
    const {placeholder, pid, process_instance_id, binary} = choice.process;
    if (placeholder || pid <= 4) throw new Error("Unavailable process.");
    return {...command, target_kind: "endpoint", endpoint_id: incident.endpoint_id,
      params: {process_instance_id, pid, binary}};
  }
  if (choice.action === "unblock") {
    return {...command, params: {block_id: choice.block.command_id}};
  }
  const {protocol, dst_ip, dst_port, src_ip, src_port} = choice.connection;
  command.params = {protocol, dst_ip, dst_port};
  if (choice.action === "block_connection") command.params = {...command.params, src_ip, src_port};
  return command;
}

export function Actions({view, session, choose}: Props & {choose: (cmd: Command) => void}) {
  if (session?.role !== "responder") return null;
  const {incident, server} = view;
  const preview = (choice: Choice) => choose(makePreview(incident, session, choice));
  return <>
    <p>Dry runs only. Review a command before sending it to the gateway.</p>
    {incident.process_nodes.map(process => <div className="target" key={process.process_instance_id}>
      <span>{process.binary} · PID {process.pid}{process.placeholder && " · placeholder"}</span>
      <button disabled={process.placeholder || process.pid <= 4}
        onClick={() => preview({action: "terminate_process", process})}>Terminate process</button>
    </div>)}
    {incident.connections.map(connection => <div className="target" key={connection.connection_id}>
      <span>{connection.src_ip}:{connection.src_port} → {connection.dst_ip}:{connection.dst_port} / {connection.protocol}</span>
      <button onClick={() => preview({action: "block_destination", connection})}>Block destination</button>
      <button onClick={() => preview({action: "block_connection", connection})}>Block connection</button>
    </div>)}
    {server.response_history.map(({command}) =>
      (command.action === "block_connection" || command.action === "block_destination") &&
      <div className="target" key={command.command_id}>
        <span>{command.command_id} · {command.params.dst_ip}:{command.params.dst_port}</span>
        <button onClick={() => preview({action: "unblock", block: command})}>Unblock</button>
      </div>)}
  </>;
}

export function DryRunReview({session, children}: {
  session: Session | null; children: (choose: (cmd: Command) => void) => React.ReactNode;
}) {
  const {revalidate} = useRevalidator();
  const dialog = useRef<HTMLDialogElement>(null);
  const [preview, setPreview] = useState<Command>();
  const [receipt, setReceipt] = useState<Command>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (preview) dialog.current?.showModal(); }, [preview]);

  async function confirm() {
    if (busy || !preview || session?.role !== "responder") return;
    setBusy(true);
    setError("");
    setReceipt(undefined);
    try {
      const stored = await sendDryRun(preview, session);
      setReceipt(stored);
      revalidate();
    } catch (failure) {
      setError(failure instanceof Error && !(failure instanceof TypeError)
        ? failure.message : "Gateway unreachable. Check history before retrying.");
    } finally {
      setBusy(false);
      dialog.current?.close();
    }
  }

  return <>
    {children(setPreview)}
    {session?.role === "responder" && <dialog ref={dialog} aria-labelledby="preview-title"
      onClose={() => setPreview(undefined)} onCancel={e => {if (busy) e.preventDefault();}}>
      <h2 id="preview-title">Review dry run</h2>
      {preview?.action.startsWith("block_") &&
        <p>The gateway targets this destination for all sources. This dry run will not change traffic.</p>}
      <pre>{JSON.stringify(preview, null, 2)}</pre>
      <button autoFocus disabled={busy} onClick={() => dialog.current?.close()}>Cancel</button>
      <button disabled={busy} onClick={confirm}>{busy ? "Sending…" : "Confirm dry run"}</button>
    </dialog>}
    {error && <p role="alert">{error} <button onClick={()=>setError("")}>Dismiss</button></p>}
    {receipt && <p role={receipt.dry_run ? "status" : "alert"}>
      {import.meta.env.MODE === "demo" ? "Simulated receipt" : "Gateway receipt"} · {receipt.command_id} · {receipt.dry_run ? "Dry run" : "Warning: live command"} · {receipt.status}
      {" "}<button onClick={()=>setReceipt(undefined)}>Dismiss</button>
    </p>}
  </>;
}

export function ResponsePanel({view, session}: Props) {
  return <section className="responses" data-step="response">
    <h2>Response</h2>
    <DryRunReview session={session}>{choose =>
      <Actions view={view} session={session} choose={choose}/>
    }</DryRunReview>
    <h3>History</h3>
    {!view.server.response_history.length && <p>No commands recorded.</p>}
    {view.server.response_history.map(({command, result}) => <details key={command.command_id}>
      <summary>{command.action.replaceAll("_", " ")} · {command.dry_run ? "Dry run" : import.meta.env.MODE==="demo" ? "Live example" : "Live"} · {historyStatus({command, result})} · {command.created_utc}</summary>
      <p>{command.command_id} · {command.requested_by}</p>
      <pre>{JSON.stringify({params: command.params, result}, null, 2)}</pre>
    </details>)}
  </section>;
}
