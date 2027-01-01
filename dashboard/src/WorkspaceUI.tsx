import {useState, type ReactNode} from "react";
import {Link, useRevalidator} from "react-router-dom";

const paths = {
  incidents:"M12 3 3.5 6v6c0 4 4 7.5 8.5 9 4.5-1.5 8.5-5 8.5-9V6L12 3Zm0 5v5m0 3v.2",
  network:"M2 12h5l3-9 4 18 3-9h5",
  history:"M3 11a9 9 0 1 1 2 7M3 5v6h6m3-4v6l4 2",
  search:"M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0ZM15 15l6 6",
  refresh:"M20 10a8 8 0 0 0-14-4L3 9m0-5v5h5M4 14a8 8 0 0 0 14 4l3-3m0 5v-5h-5",
  download:"M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4",
  arrow:"M4 12h16m-6-6 6 6-6 6", next:"m9 6 6 6-6 6", back:"m15 6-6 6 6 6",
  link:"M10 14a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-2 2m3 4a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l2-2",
  close:"M6 6l12 12M18 6 6 18", external:"M7 17 18 6M8 6h10v10",
  server:"M3 4h18v6H3zM3 14h18v6H3zM7 7h1m-1 10h1",
  clock:"M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0ZM12 7v5l3 2",
  bolt:"M13 2 4 14h7l-1 8 10-13h-8z",
  pulse:"M4 20V9m5 11V4m6 16v-7m5 7V7",
  stop:"M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0ZM6 6l12 12"
};
export function Icon({name, size=17}:{name:keyof typeof paths;size?:number}) {
  return <svg width={size} height={size} viewBox="0 0 24 24" stroke="currentColor" strokeWidth="1.8"
    strokeLinecap="round" strokeLinejoin="round" fill="none" aria-hidden><path d={paths[name]}/></svg>;
}

export function Heading({title,description}:{title:string;description:string}) {
  const refresh=useRevalidator();
  return <div className="heading"><div><h1>{title}</h1><p>{description}</p></div>
    <button className="btn" disabled={refresh.state!=="idle"} onClick={()=>refresh.revalidate()}>
      <Icon name="refresh"/>{refresh.state==="idle"?"Refresh":"Refreshing…"}</button></div>;
}

export function Search({value,set,hint}:{value:string;set:(s:string)=>void;hint:string}) {
  return <label className="search"><Icon name="search"/><input type="search" value={value}
    onChange={e=>set(e.target.value)} placeholder={hint} aria-label={hint}/></label>;
}

export function Filter({label,value,set,options}:{label:string;value:string;set:(s:string)=>void;options:string[]}) {
  return <select aria-label={label} value={value} onChange={e=>set(e.target.value)}>
    <option value="">{label}</option>{options.map(key=><option key={key} value={key}>{key.replaceAll("_"," ")}</option>)}
  </select>;
}

export function Badge({value,label}:{value:string;label?:string}) {
  return <span className="badge" data-tone={value}>{label || value.replaceAll("_"," ")}</span>;
}

export function Stamp({value}:{value?:string}) {
  if(!value || !Number.isFinite(Date.parse(value))) return <>—</>;
  const date=new Date(value);
  return <time dateTime={value} title={value}>{date.toISOString().slice(11,19)}
    <small>{date.toLocaleDateString("en-GB",{timeZone:"UTC",month:"short",day:"2-digit"})}</small></time>;
}

export function Related({id}:{id?:string|null}) {
  return id ? <Link className="related" to={"/incidents/"+encodeURIComponent(id)} title={id}>
    <Icon name="link" size={14}/>Linked<Icon name="external" size={13}/></Link> : <span className="subtle">Unlinked</span>;
}

export function Page<T>({items,columns,render,clear,empty}:{items:T[];columns:string[];
  render:(item:T,i:number)=>ReactNode; clear?:()=>void; empty:string}) {
  const [page,setPage]=useState(0);
  const size=10, pages=Math.ceil(items.length/size);
  const current=Math.min(page,Math.max(0,pages-1));
  const start=current*size;
  if(!items.length) return <div className="empty"><Icon name="search" size={26}/>
    <b>{clear?"No matches":empty}</b>{clear && <button className="btn" onClick={clear}>Clear filters</button>}</div>;
  return <><div className="table-scroll"><table><thead><tr>{columns.map(c=><th key={c} scope="col">{c}</th>)}</tr></thead>
    <tbody>{items.slice(start,start+size).map(render)}</tbody></table></div>
    <div className="pager"><span>{start+1}–{Math.min(start+size,items.length)} of {items.length}</span>
      <button disabled={current===0} onClick={()=>setPage(current-1)} aria-label="Previous page"><Icon name="back"/></button>
      <span>{current+1} / {pages}</span>
      <button disabled={current>=pages-1} onClick={()=>setPage(current+1)} aria-label="Next page"><Icon name="next"/></button>
    </div></>;
}
