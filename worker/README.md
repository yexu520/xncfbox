# xncfbox-residential — Worker

Residential-only fork of the upstream `xncfbox` single-Worker package
(`worker/xncfbox/` in hanhaoops/xnvgatebox, GPL-3.0-only).

It provides:

- `/health`: health check (reports `residential_only: true`)
- `/admin`: management page (residential-only node list)
- `/check?proxy=sstp://...`: protected SSTP node check
- `/sub?token=...`: protected VLESS subscription — residential nodes only
- `/?sstp=...&globalproxy=1`: TCP-only VLESS over WebSocket data plane

The data plane only connects to VPN Gate SSTP nodes that are already in
the KV manifest. Supports TCP/IPv4; no UDP, IPv6 or arbitrary forwarding.

## Residential-only enforcement (this fork)

The Worker is the last line of defence, not just a publisher:

- `validateNode()` rejects any node whose `ip_type` is not
  `strict_residential` or `likely_residential`, or that is missing
  `ip_type`, `asn`, `isp` or `residential_evidence`.
- `validateManifest()` (read side: `/health`, `/api/status`, `/sub`,
  data plane) requires a fully residential, non-empty stored manifest.
- **Filter rule for `PUT /api/manifest`: at least one residential node
  = accept, non-residential nodes are dropped, zero residential =
  reject.** `filterResidentialManifest()` drops every node that fails
  `validateNode()` and publishes only the residential ones to KV,
  reporting how many were dropped. Only when zero residential nodes
  remain is the whole PUT rejected with HTTP 400 (`invalid_manifest`)
  and the existing KV manifest left untouched. A mixed manifest is
  never published as-is, and a non-residential node never reaches KV.
- The same rule is applied locally in `publish_manifest.py` before any
  PUT is attempted, and in `refresh.py` before any manifest is written
  (it only ever writes residential nodes in the first place).

## Deploy

1. Copy `wrangler.toml.example` to `wrangler.toml`.
2. Create a new KV Namespace, only for this Worker.
3. Set secrets with `wrangler secret put`: `VLESS_UUID`, `ADMIN_TOKEN`,
   `SUB_TOKEN` and `CHECKER_TOKEN`.
4. Run `npx wrangler deploy` in this directory.
5. Put the Worker's HTTPS address in the `WORKER_URL` environment
   variable used by `refresh.py` / `publish_manifest.py`. There is no
   default Worker URL — you must deploy your own.

Example:

```sh
npx wrangler secret put VLESS_UUID
npx wrangler secret put ADMIN_TOKEN
npx wrangler secret put SUB_TOKEN
npx wrangler secret put CHECKER_TOKEN
```

The refresh scripts read the public VPN Gate CSV, ask this same Worker
to verify SSTP twice per candidate, classify the exit IP as residential
or not, and call the protected `/api/manifest` to atomically write a
credential-free manifest into the dedicated KV. No Cloudflare API token
is needed.
