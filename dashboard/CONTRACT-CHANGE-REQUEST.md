# Endpoint event rate

Deferred. The inventory shows **Not reported** for events per minute. The heartbeat schema permits an optional rate, but EndpointStatus currently omits it. Keep the dashboard independent of that field until the agents supply it and the gateway stores it.

A future change needs Rakan's agreement on the gateway implementation and a separate shared-contract review with Anas. That PR would update OpenAPI and regenerate dashboard/src/schema.ts. A measured zero must remain distinct from a missing reading.

Please also confirm the mock's incidents, endpoints and commands counter names and their scope for GET /stats. The dashboard treats other or absent keys as unknown.
