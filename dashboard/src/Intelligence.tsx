import type {components} from "./schema";
import "./intelligence.css";

type Entries = components["schemas"]["server_incident_view.schema"]["server"]["enrichment"];
const labels = {
  malicious: "Malicious", suspicious: "Suspicious", clean: "Clean",
  unknown: "Unknown", "lab-test": "Lab test · synthetic indicator",
} satisfies Record<Entries[number]["verdict"], string>;

export function Intelligence({entries}: {entries: Entries}) {
  const groups = new Map<string, Entries>();
  for (const entry of entries) {
    const key = entry.indicator_type + ":" + entry.value;
    const group = groups.get(key);
    if (group) group.push(entry);
    else groups.set(key, [entry]);
  }
  return <section className="intelligence" data-step="intelligence">
    <h2>Threat intelligence</h2>
    {!groups.size && <p>No enrichment reported for this incident.</p>}
    {Array.from(groups, ([key, hits]) => <div key={key} className="indicator">
      <h3>{hits[0].indicator_type.replace("_", " ").toUpperCase()} · <code>{hits[0].value}</code></h3>
      {hits.map((hit, index) => <div className="finding" key={index}>
        <div className="meta">
          <strong data-verdict={hit.verdict}>{labels[hit.verdict]}</strong>
          <b>{hit.source}</b>
          <time dateTime={hit.fetched_utc}>{hit.fetched_utc}</time>
        </div>
        {Boolean(hit.tags?.length) && <p>{hit.tags?.join(" · ")}</p>}
        {hit.detail && Object.keys(hit.detail).length > 0 &&
          <details><summary>Source details</summary><pre>{JSON.stringify(hit.detail, null, 2)}</pre></details>}
      </div>)}
    </div>)}
  </section>;
}
