import assert from 'node:assert/strict';
import worker from '../worker/worker.mjs';

const handleRequest = worker.fetch;

const uuid = '01234567-89ab-4cde-8123-456789abcdef';
let storedManifest;
const residentialNode = (overrides = {}) => ({
  node_id: 'test-node',
  hostname: 'vpn123.opengw.net',
  country: 'US',
  sstp_host: 'vpn123.opengw.net',
  sstp_port: 443,
  expected_exit_ip: '203.0.113.10',
  actual_exit_ip: '203.0.113.10',
  verified_at: new Date().toISOString(),
  expires_at: new Date(Date.now() + 3600000).toISOString(),
  ip_type: 'strict_residential',
  asn: 'AS7922',
  isp: 'Comcast Cable Communications, LLC',
  residential_evidence: {
    residential: true, hosting: false, confidence: 'high',
    reason: 'explicit_residential', provider: 'ipapi.is',
  },
  ...overrides,
});
const residentialManifest = (nodes) => ({
  schema_version: 1,
  kind: 'vpngate_cf_validated_nodes',
  generated_at: new Date().toISOString(),
  expires_at: new Date(Date.now() + 3600000).toISOString(),
  scope: 'tcp_ipv4_ws',
  data_plane: { base_path: '/' },
  residential_only: true,
  residential_mode: 'strict',
  nodes,
});
const env = {
  VLESS_UUID: uuid,
  ADMIN_TOKEN: 'admin-token',
  SUB_TOKEN: 'sub-token',
  CHECKER_TOKEN: 'check-token',
  MANIFEST: {
    async get() { return storedManifest || residentialManifest([residentialNode()]); },
    async put(key, value) { assert.equal(key, 'manifest:current'); storedManifest = JSON.parse(value); },
  },
  __checkSstp: async () => ({ exitIp: '203.0.113.10', assignedIp: '10.0.0.2' }),
};

const request = (path, init = {}) => new Request('https://xncfbox.example' + path, init);
const putManifest = (manifest) => handleRequest(request('/api/manifest', {
  method: 'PUT',
  headers: { Authorization: 'Bearer admin-token', 'content-type': 'application/json' },
  body: JSON.stringify(manifest),
}), env);

const health = await handleRequest(request('/health'), env);
assert.equal(health.status, 200);
const healthJson = await health.json();
assert.equal(healthJson.service, 'xncfbox');
assert.equal(healthJson.residential_only, true);
assert.equal(healthJson.configured, true);
assert.ok(!JSON.stringify(healthJson).includes(uuid));

const unauthorized = await handleRequest(request('/check?proxy=sstp%3A%2F%2Fvpn%3Avpn%40vpn123.opengw.net%3A443'), env);
assert.equal(unauthorized.status, 401);

const checked = await handleRequest(request('/check?proxy=sstp%3A%2F%2Fvpn%3Avpn%40vpn123.opengw.net%3A443', {
  headers: { Authorization: 'Bearer check-token' },
}), env);
assert.equal(checked.status, 200);
assert.equal((await checked.json()).success, true);

const subscription = await handleRequest(request('/sub?token=sub-token'), env);
assert.equal(subscription.status, 200);
const encoded = await subscription.text();
assert.ok(encoded.length > 20);

const admin = await handleRequest(request('/admin'), env);
assert.equal(admin.status, 200);
assert.ok((await admin.text()).includes('xncfbox'));

const currentManifest = await env.MANIFEST.get();
const published = await putManifest(currentManifest);
assert.equal(published.status, 200);

// Filter rule (residential-only): at least one residential node =
// accept and drop the non-residential ones; only zero residential
// rejects the whole PUT and leaves KV untouched.
const before = JSON.stringify(storedManifest);
const mixed = residentialManifest([
  residentialNode(),
  residentialNode({ node_id: 'bad-node', expected_exit_ip: '203.0.113.20', actual_exit_ip: '203.0.113.20', ip_type: 'datacenter' }),
]);
const mixedResult = await putManifest(mixed);
assert.equal(mixedResult.status, 200);
assert.equal(JSON.parse(await mixedResult.text()).nodes, 1);
assert.equal(storedManifest.nodes.length, 1);
assert.equal(storedManifest.nodes[0].ip_type, 'strict_residential');
assert.equal(storedManifest.nodes[0].node_id, 'test-node');

const missingType = residentialManifest([
  residentialNode(),
  residentialNode({ node_id: 'no-type' }),
]);
delete missingType.nodes[1].ip_type;
assert.equal((await putManifest(missingType)).status, 200);
assert.equal(storedManifest.nodes.length, 1);

const beforeZero = JSON.stringify(storedManifest);
const zeroResidential = residentialManifest([
  residentialNode({ ip_type: 'unknown', asn: 'AS12345', isp: 'Unknown ISP' }),
]);
assert.equal((await putManifest(zeroResidential)).status, 400);
assert.equal(JSON.stringify(storedManifest), beforeZero, 'zero-residential manifest must not overwrite KV');

const empty = residentialManifest([]);
assert.equal((await putManifest(empty)).status, 400);
assert.equal(JSON.stringify(storedManifest), beforeZero, 'empty manifest must not overwrite KV');

// A likely_residential node is accepted when the rest is valid.
const likely = residentialManifest([residentialNode({ ip_type: 'likely_residential' })]);
assert.equal((await putManifest(likely)).status, 200);

const unknownNode = await handleRequest(request('/?sstp=vpn%3Avpn%40other123.opengw.net%3A443&globalproxy=1', {
  headers: { Upgrade: 'websocket' },
}), env);
assert.equal(unknownNode.status, 403);

console.log('xncfbox-residential worker checks passed');
