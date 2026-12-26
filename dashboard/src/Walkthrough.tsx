import {useEffect, useState} from "react";
import {useSearchParams} from "react-router-dom";

export const steps=[
  {id:"graph",title:"Graph",note:"Trace the process chain. Dashed lines show inferred relationships."},
  {id:"connections",title:"Correlation",note:"Compare host connections with the gateway records."},
  {id:"prediction",title:"ML verdict",note:"Read the model version, raw score and decision threshold."},
  {id:"intelligence",title:"Intelligence",note:"Check each source and look for synthetic indicators."},
  {id:"response",title:"Response",note:"Review the available actions and history. This tour sends no commands."},
];

export function Techniques({ids}:{ids:string[]}) {
  if(!ids.length) return null;
  return <div className="techniques" aria-label="ATT&CK techniques">
    <b>ATT&amp;CK</b>
    {ids.map(id=><span key={id}>{id} {Object.hasOwn(__NEXUS_TECHNIQUES__,id) && __NEXUS_TECHNIQUES__[id].name}</span>)}
  </div>;
}

export function Walkthrough() {
  const [params,setParams]=useSearchParams();
  const enabled=params.get("walkthrough")==="1";
  const [index,setIndex]=useState(0);
  const step=steps[index];
  function toggle() {
    setIndex(0);
    const next=new URLSearchParams(params);
    if(enabled) next.delete("walkthrough");
    else next.set("walkthrough","1");
    setParams(next,{replace:true});
    if(enabled) window.scrollTo(0,0);
  }
  useEffect(()=>{
    if(!enabled) return;
    const node=document.querySelector<HTMLElement>('[data-step="'+step.id+'"]');
    if(!node) return;
    node.classList.add("highlight");
    node.scrollIntoView({block:"start"});
    return ()=>node.classList.remove("highlight");
  },[step,enabled]);
  if(!enabled) return <button className="btn" onClick={toggle}>Start walkthrough</button>;
  return <aside className="tour" aria-label="Incident walkthrough">
    <div aria-live="polite"><strong>{index+1} / {steps.length} · {step.title}</strong><span>{step.note}</span></div>
    <div className="tour-actions">
      <button className="btn" disabled={!index} onClick={()=>setIndex(index-1)}>Back</button>
      {index<steps.length-1 && <button className="btn" onClick={()=>setIndex(index+1)}>Next</button>}
      <button className="btn" onClick={toggle}>{index===steps.length-1?"Finish":"Exit"}</button>
    </div>
  </aside>;
}
