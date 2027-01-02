import {techniques} from "./techniques.mjs";
import { defineConfig } from "vite";

export default defineConfig(({command, isPreview}) => {
  const development = command === "serve" && !isPreview;
  const fixture = development && process.env.NEXUS_MOCK_TOKEN;
  const gateway = development && process.env.NEXUS_GATEWAY_URL;
  if (fixture && gateway) throw new Error("Set only NEXUS_MOCK_TOKEN or NEXUS_GATEWAY_URL.");
  if (gateway && new URL(gateway).protocol !== "https:") {
    throw new Error("NEXUS_GATEWAY_URL must use HTTPS.");
  }

  const mockProxy = fixture ? {
    "^/api/v1/(?:incidents(?:/[^/?]+(?:/correlations/[^/?]+/pin)?)?|health|stats|endpoints|network/alerts|response/commands)(?:[?].*)?$": {
      target: "http://127.0.0.1:8000",
      configure(proxy: import("vite").ProxyServer) {
        proxy.on("proxyReq", (request, incoming) => {
          request.removeHeader("authorization");
          if (incoming.method === "GET" ||
              (incoming.method === "POST" && incoming.url?.split("?")[0].endsWith("/pin"))) {
            request.setHeader("Authorization", "Bearer " + fixture);
          }
        });
      },
    },
  } : {};
  const apiProxy = gateway ? {
    "/auth": {target: gateway, changeOrigin: true},
    "/api/v1": {target: gateway, changeOrigin: true},
  } : mockProxy;

  return {
    base: development ? "/" : "/ui/",
    define: {__NEXUS_TECHNIQUES__:JSON.stringify(techniques),__NEXUS_FIXTURE_MODE__: JSON.stringify(Boolean(fixture))},
    server: {host: "127.0.0.1", proxy: apiProxy},
    preview: {proxy: {}},
  };
});
