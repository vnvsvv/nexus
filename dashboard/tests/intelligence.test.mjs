import {strict as assert} from "node:assert";
import {readFile} from "node:fs/promises";
import {test} from "node:test";
import {createServer} from "vite";

const view = JSON.parse(await readFile(new URL(
  "../../contracts/fixtures/server_incident_view_linux_l1.json", import.meta.url,
)));
import {createElement} from "react";
import {renderToStaticMarkup} from "react-dom/server";

test("intelligence groups sources by indicator, separates lab hits and escapes feed text", async t => {
  const vite = await createServer({
    configFile: false,
    define: {__NEXUS_FIXTURE_MODE__: "false"},
    optimizeDeps: {noDiscovery: true},
    server: {middlewareMode: true, ws: false},
    appType: "custom",
  });
  t.after(() => vite.close());
  const {Intelligence} = await vite.ssrLoadModule("/src/Intelligence.tsx");
  const render = entries => renderToStaticMarkup(createElement(Intelligence, {entries}));
  const [lab, hash] = view.server.enrichment;
  const html = render([lab, hash, {...lab, source: "<script>", verdict: "unknown", tags: []}]);
  assert.equal(html.split(lab.value).length, 2);
  for (const value of ["Lab test", lab.source, hash.value, "Unknown", "&lt;script&gt;", "scenario-l1"]) {
    assert.ok(html.includes(value), value);
  }
  assert.match(render([]), /No enrichment/);
});
