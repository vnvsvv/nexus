# Endpoint event rate

Anas and Rakan, please review whether GET /endpoints can include the optional nullable events_per_minute reading already present in heartbeat.schema.json. EndpointStatus in contracts/openapi.yaml currently omits it. Retain zero as a real reading and use missing or null for unknown. On approval, expose the stored value through the gateway and mock, regenerate dashboard/src/schema.ts and add a column and regression test. The current UI leaves this out.

Please also confirm the mock's incidents, endpoints and commands counter names and their scope for GET /stats. The dashboard treats other or absent keys as unknown.
