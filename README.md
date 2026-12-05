# xncfbox-residential

Residential-only fork of the upstream `xncfbox` single-Worker package
(`worker/xncfbox/` in hanhaoops/xnvgatebox, GPL-3.0-only).

Upstream xncfbox publishes any VPN Gate SSTP node that passes a
connectivity check, with `ip_type: "unknown"`. This fork publishes
**only nodes verified as residential** — every node in the manifest is
`strict_residential` or `likely_residential`, with ASN / ISP evidence.
Datacenter, mobile, business, unknown, missing-field and
conflicting-evidence IPs are never published.

## How it works — two gates

```
VPN Gate CSV
  -> Gate 1: Worker /check (SSTP, twice, same exit IP)
  -> Gate 2: IP-intelligence classification (residential or reject)
  -> manifest (residential nodes only)
  -> PUT /api/manifest (Worker filters again, publishes to KV)
  -> /sub (VLESS subscription, residential nodes only)
```

**Gate 1 — SSTP check (unchanged from upstream).** `refresh.py` asks
the deployed Worker to connect to the VPN Gate SSTP node twice. Both
runs must return `type=sstp`, `success=true`, the same hostname/port,
and the same public exit IP.

**Gate 2 — Residential check (new).** The exit IP is looked up with an
IP-intelligence provider and classified (same rule family as
`src/vpngate_toolbox/classifier.py` in the upstream repo):

- `strict_residential` — provider says `is_residential=true` AND
  `is_hosting=false`, and country + ASN + ISP are all present.
- `likely_residential` — `is_hosting=false`, ASN type is `isp`, ISP name
  matches a consumer/home-broadband pattern (Comcast, Spectrum, NTT,
  KDDI, BT, Orange, Deutsche Telekom, …), country + ASN + ISP present.
- Everything else is rejected: datacenter/hosting, mobile, business,
  unknown, missing fields, conflicting evidence, or no provider
  reachable at all. No evidence = no publish.

Default intelligence source (no API key needed): `api.ipapi.is`,
fallback `ipwho.is`. You can override with your own provider:

- `INTELLIGENCE_URL_TEMPLATE` — HTTPS URL containing `{ip}`, e.g.
  `https://<host>/lookup/{ip}`
- `INTELLIGENCE_TOKEN` — sent as `X-API-Key` when set.

Results are cached per IP for 24h (`XNCFBOX_INTELLIGENCE_CACHE`,
default `data/xncfbox/intelligence-cache.json`) so the same IP is not
re-queried every 20 minutes.

## Filter rule — read this first

**At least one residential node = accept, non-residential nodes are
dropped, zero residential = reject.**

- `refresh.py`: only residential nodes are written to the manifest. If
  zero residential nodes verify, it exits non-zero
  (`no_residential_nodes`) and writes **no** manifest at all.
- `publish_manifest.py`: filters the manifest locally to residential
  nodes before PUT. If zero residential nodes remain, it exits non-zero
  (`manifest_zero_residential_nodes`) and does **not** PUT.
- Worker `PUT /api/manifest`: `filterResidentialManifest()` drops
  non-residential nodes and publishes only the residential ones to KV
  (response reports `nodes` and `dropped`). Only when zero residential
  nodes remain is the whole PUT rejected with HTTP 400
  (`invalid_manifest`) and the existing KV manifest left untouched.

There is no fallback to non-residential nodes anywhere in this chain.

## What happens when no residential nodes are found

- That run publishes nothing.
- The Worker keeps serving the previous manifest until it expires
  (default 60 minutes, `XNCFBOX_MANIFEST_TTL_SECONDS`).
- After expiry, `/sub` returns `manifest_unavailable` (HTTP 503) and
  `/health` reports `manifest_ready: false`.
- The next run (20 minutes later, or manual) tries again. This is
  expected behaviour: a residential-only subscription is sometimes
  empty rather than ever serving a datacenter IP.

## Environment variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `WORKER_URL` | *(none, required)* | Your deployed Worker, e.g. `https://xncfbox-xxx.workers.dev`. No default — never points at the upstream author's Worker. |
| `CHECKER_TOKEN` | *(required)* | Worker `CHECKER_TOKEN` secret, for `/check`. |
| `ADMIN_TOKEN` | *(required)* | Worker `ADMIN_TOKEN` secret, for `PUT /api/manifest`. |
| `XNCFBOX_RESIDENTIAL_MODE` | `strict` | `strict` = only `strict_residential`; `likely` = also allow `likely_residential`. |
| `XNCFBOX_CANDIDATE_LIMIT` | `50` | VPN Gate candidates checked per run (raised from upstream 20, because most are filtered out). |
| `XNCFBOX_MAX_NODES` | `3` | Max residential nodes published per run. |
| `XNCFBOX_CHECK_CONCURRENCY` | `3` | Parallel SSTP checks. |
| `XNCFBOX_MANIFEST_TTL_SECONDS` | `3600` | Node evidence validity (60 min). |
| `XNCFBOX_INTELLIGENCE_CACHE` | `data/xncfbox/intelligence-cache.json` | Per-IP intelligence cache file (24h TTL). |
| `CF_MANIFEST_PATH` | `data/xncfbox/cf_manifest.json` | Where `refresh.py` writes the manifest. |
| `INTELLIGENCE_URL_TEMPLATE` | *(unset)* | Custom intelligence provider URL, must be HTTPS and contain `{ip}`. |
| `INTELLIGENCE_TOKEN` | *(unset)* | Sent as `X-API-Key` to the custom provider. |

## Deploy the Worker

See `worker/README.md`. In short:

```sh
cp worker/wrangler.toml.example worker/wrangler.toml
# edit wrangler.toml: set your KV namespace id
npx wrangler secret put VLESS_UUID
npx wrangler secret put ADMIN_TOKEN
npx wrangler secret put SUB_TOKEN
npx wrangler secret put CHECKER_TOKEN
cd worker && npx wrangler deploy
```

## Run in a container (no TUN / systemd needed)

The refresh scripts are pure Python stdlib — no OpenVPN, no TUN, no
systemd. The SSTP check runs inside the Cloudflare Worker, not locally.

```sh
apt-get update && apt-get install -y python3   # if needed
export WORKER_URL=https://xncfbox-xxx.workers.dev
export CHECKER_TOKEN=...
export ADMIN_TOKEN=...
export CF_MANIFEST_PATH=/tmp/cf_manifest.json

python3 refresh.py
python3 publish_manifest.py
```

Cron, every 20 minutes:

```
*/20 * * * * WORKER_URL=https://xncfbox-xxx.workers.dev CHECKER_TOKEN=... ADMIN_TOKEN=... CF_MANIFEST_PATH=/tmp/cf_manifest.json python3 /path/to/refresh.py && python3 /path/to/publish_manifest.py >> /var/log/xncfbox-residential.log 2>&1
```

Keep tokens in environment / a 0600 `.env` file, never in the repo.
Verify with `curl https://xncfbox-xxx.workers.dev/health` — it should
show `configured: true`, `residential_only: true`,
`manifest_ready: true`.

Or use GitHub Actions: `.github/workflows/xncfbox.yml` runs the same
two scripts every hour (and on demand), with secrets
`XNCFBOX_WORKER_URL`, `XNCFBOX_CHECKER_TOKEN`, `XNCFBOX_ADMIN_TOKEN`.

## Project layout

```
README.md                  this file
LICENSE                    GPL-3.0-only
refresh.py                 Gate 1 + Gate 2, writes the manifest
publish_manifest.py        filters to residential, PUTs to the Worker
worker/
  worker.mjs               single Worker (filter + validate + data plane)
  selfhosted_edge.mjs      TCP-only VLESS over WebSocket to SSTP
  wrangler.toml.example    copy to wrangler.toml, fill in your KV id
  README.md                Worker deploy + filter rule
tests/
  test_xncfbox.mjs         Worker tests, incl. filter-rule cases
  test_xncfbox_refresh.py  refresh.py tests (mocked, no live calls)
  test_residential.py      classifier + cache + publish-filter tests
.github/workflows/
  xncfbox.yml              hourly refresh + publish
```

## Tests

```sh
python3 -m py_compile refresh.py publish_manifest.py
python3 -m unittest discover -s tests -v
node tests/test_xncfbox.mjs
```

All tests use mocked responses — no live Cloudflare, VPN Gate or paid
API calls.

## Limitations

- Residential classification depends on the intelligence provider. It
  is evidence, not a guarantee: a provider can be wrong, stale, or
  rate-limited (429). When a provider cannot identify an IP, the node
  is rejected rather than assumed residential.
- Most VPN Gate candidates are not residential, so runs often publish
  fewer than `XNCFBOX_MAX_NODES` nodes, and sometimes none at all.
  Raising `XNCFBOX_CANDIDATE_LIMIT` helps; it cannot create residential
  nodes that do not exist in the current VPN Gate pool.
- `likely_residential` is a heuristic (consumer ISP + not hosting). If
  you need the strictest guarantee, keep the default `strict` mode.
- TCP/IPv4 only, no UDP, same as upstream xncfbox.

## License

GPL-3.0-only. See `LICENSE`. Based on `worker/xncfbox/` from
hanhaoops/xnvgatebox; the residential classifier, cache, filter rule
and this README are new in this fork.
