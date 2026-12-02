import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, verify, createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { refreshAll, refreshScheduled } from './worker.mjs';
import { validateTimestampKey } from './provision-secret.mjs';

const DAY = 86_400_000;
const NOW = Date.now();
const bytes = value => new TextEncoder().encode(typeof value === 'string' ? value : JSON.stringify(value));
const text = value => new TextDecoder().decode(value);
const hash = value => createHash('sha256').update(value).digest('hex');
const message = (role, kind, value) => Buffer.concat([Buffer.from(`khandaq-update-${role}-v1\0${kind}\0`), Buffer.from(value)]);

function key() {
  const pair = generateKeyPairSync('ed25519');
  const seed = pair.privateKey.export({ type: 'pkcs8', format: 'der' }).subarray(-32);
  const raw = pair.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
  return { ...pair, secret: 'KQS1.' + seed.toString('base64url'), public: raw.toString('base64') };
}

class MemoryBucket {
  objects = new Map();
  writes = [];
  revision = 0;
  beforePut = null;
  beforeHead = null;
  seed(key, value) {
    const body = typeof value === 'string' ? bytes(value) : new Uint8Array(value);
    const entry = { bytes: body, etag: String(++this.revision), size: body.length };
    this.objects.set(key, entry);
    return entry;
  }
  async get(key) {
    const entry = this.objects.get(key);
    return entry ? { ...entry, arrayBuffer: async () => entry.bytes.slice().buffer } : null;
  }
  async head(key) {
    this.beforeHead?.(key);
    return this.objects.get(key) ?? null;
  }
  async put(key, value, options) {
    await this.beforePut?.(key, value, options);
    const previous = this.objects.get(key);
    if (options.onlyIf?.etagMatches && previous?.etag !== options.onlyIf.etagMatches) return null;
    if (options.onlyIf?.etagDoesNotMatch === '*' && previous) return null;
    const entry = this.seed(key, value);
    this.writes.push({ key, options });
    return entry;
  }
}

function fixture({ sequence = '1', timestampSequence = '1000', now = NOW } = {}) {
  const keys = { release: key(), content: key(), timestamp: key() };
  const trust = Object.fromEntries(Object.entries(keys).map(([role, value]) => [role, [value.public]]));
  const bucket = new MemoryBucket();
  const base = 'al-khandaq/stable';
  const manifest = bytes(JSON.stringify({ schema: 2, kind: 'release', channel: 'stable', sequence: 'SEQUENCE', issued_at: new Date(now - DAY).toISOString(), expires_at: new Date(now + 180 * DAY).toISOString() }).replace('"SEQUENCE"', sequence));
  const timestamp = bytes(JSON.stringify({ schema: 1, role: 'timestamp', for: 'release', channel: 'stable', sequence: 'SEQUENCE', issued_at: new Date(now - 10 * DAY).toISOString(), expires_at: new Date(now - 3 * DAY).toISOString(), manifest: { sequence: 'MANIFEST_SEQUENCE', size: manifest.length, sha256: hash(manifest) } }).replace('"SEQUENCE"', timestampSequence).replace('"MANIFEST_SEQUENCE"', sequence));
  const seal = (role, kind, value, signingKey = keys[role]) => `${role === 'manifest' ? 'KQM1' : 'KQT1'}.${sign(null, message(role, kind, value), signingKey.privateKey).toString('base64url')}\n`;
  bucket.seed(`${base}/manifest.json`, manifest);
  bucket.seed(`${base}/manifest.json.sig`, seal('manifest', 'release', manifest, keys.release));
  bucket.seed(`${base}/timestamp.json`, timestamp);
  bucket.seed(`${base}/timestamp.json.sig`, seal('timestamp', 'release', timestamp));
  const env = { UPDATES: bucket, TIMESTAMP_KEY: keys.timestamp.secret, UPDATE_PREFIX: 'al-khandaq', CHANNELS: ['stable'] };
  return { keys, trust, bucket, base, seal, env, now, run: () => refreshAll(env, { now, trust }) };
}

function verifies(f, body = f.bucket.objects.get(`${f.base}/timestamp.json`).bytes) {
  return text(f.bucket.objects.get(`${f.base}/timestamp.json.sig`).bytes).trim().split('\n').some(line => line.startsWith('KQT1.') && verify(null, message('timestamp', 'release', body), f.keys.timestamp.publicKey, Buffer.from(line.slice(5), 'base64url')));
}

test('daily schedules refresh their own channel without touching the other timestamp', async () => {
  const f = fixture();
  const content = 'al-khandaq/content/stable';
  const manifest = bytes({ schema: 2, kind: 'content', channel: 'stable', sequence: 1, issued_at: new Date(f.now - DAY).toISOString(), expires_at: new Date(f.now + 30 * DAY).toISOString() });
  const timestamp = bytes({ schema: 1, role: 'timestamp', for: 'content', channel: 'stable', sequence: 1, issued_at: new Date(f.now - DAY).toISOString(), expires_at: new Date(f.now + DAY).toISOString(), manifest: { sequence: 1, size: manifest.length, sha256: hash(manifest) } });
  f.bucket.seed(`${content}/manifest.json`, manifest);
  f.bucket.seed(`${content}/manifest.json.sig`, f.seal('manifest', 'content', manifest, f.keys.content));
  f.bucket.seed(`${content}/timestamp.json`, timestamp);
  f.bucket.seed(`${content}/timestamp.json.sig`, f.seal('timestamp', 'content', timestamp));
  f.env.SCHEDULE_KINDS = { '0 3 * * *': ['release'], '5 3 * * *': ['content'] };
  const releaseRun = await refreshScheduled({ cron: '0 3 * * *' }, f.env, { now: f.now, trust: f.trust });
  assert.deepEqual(releaseRun.map(result => result.kind), ['release']);
  assert.deepEqual(f.bucket.objects.get(`${content}/timestamp.json`).bytes, timestamp);
  const releaseTimestamp = f.bucket.objects.get(`${f.base}/timestamp.json`).bytes;
  const contentRun = await refreshScheduled({ cron: '5 3 * * *' }, f.env, { now: f.now + 1000, trust: f.trust });
  assert.deepEqual(contentRun.map(result => result.kind), ['content']);
  assert.deepEqual(f.bucket.objects.get(`${f.base}/timestamp.json`).bytes, releaseTimestamp);
  const signed = f.bucket.objects.get(`${content}/timestamp.json`).bytes;
  assert.ok(text(f.bucket.objects.get(`${content}/timestamp.json.sig`).bytes).trim().split('\n').some(line => verify(null, message('timestamp', 'content', signed), f.keys.timestamp.publicKey, Buffer.from(line.slice(5), 'base64url'))));
});

test('unconfigured schedules fail before any bucket writes', async () => {
  const f = fixture();
  f.env.SCHEDULE_KINDS = { '0 3 * * *': ['release'] };
  await assert.rejects(refreshScheduled({ cron: '* * * * *' }, f.env, { now: f.now, trust: f.trust }), /Unconfigured timestamp schedule/);
  assert.equal(f.bucket.writes.length, 0);
});

test('invalid refresh kinds fail before any bucket writes', async () => {
  const f = fixture();
  for (const kinds of [[], ['licence'], ['release', 'content', 'release']]) {
    await assert.rejects(refreshAll(f.env, { now: f.now, trust: f.trust, kinds }), /Invalid refresh kinds/);
  }
  assert.equal(f.bucket.writes.length, 0);
});

test('refreshes an expired record, skips unpublished content, and preserves the manifest', async () => {
  const f = fixture();
  const old = f.bucket.objects.get(`${f.base}/timestamp.json`).bytes;
  const result = await f.run();
  assert.equal(result[0].status, 'refreshed');
  assert.equal(result[1].status, 'unpublished');
  assert.ok(verifies(f));
  assert.ok(verifies(f, old));
  const timestamp = JSON.parse(text(f.bucket.objects.get(`${f.base}/timestamp.json`).bytes));
  assert.equal(Date.parse(timestamp.expires_at) - Date.parse(timestamp.issued_at), 7 * DAY);
  assert.ok(f.bucket.writes.every(write => !write.key.includes('manifest.json')));
  assert.equal(JSON.parse(text(f.bucket.objects.get('al-khandaq/.timestamp-refresher/lease.json').bytes)).expires_at, 0);
  const first = timestamp.sequence;
  await f.run();
  assert.equal(JSON.parse(text(f.bucket.objects.get(`${f.base}/timestamp.json`).bytes)).sequence, first + 1);
});

test('retains exact uint64 values above the JavaScript safe integer range', async () => {
  const f = fixture({ sequence: '18446744073709551615', timestampSequence: '9007199254740993' });
  await f.run();
  const output = text(f.bucket.objects.get(`${f.base}/timestamp.json`).bytes);
  assert.match(output, /"sequence": 9007199254740994/);
  assert.match(output, /"sequence": 18446744073709551615/);
  assert.ok(verifies(f));
});

test('refreshes published content with its own role key and preserves rotation lines', async () => {
  const f = fixture();
  const base = 'al-khandaq/content/stable';
  const manifest = bytes(text(f.bucket.objects.get(`${f.base}/manifest.json`).bytes).replace('"kind":"release"', '"kind":"content"'));
  const prior = JSON.parse(text(f.bucket.objects.get(`${f.base}/timestamp.json`).bytes));
  prior.for = 'content';
  prior.manifest = { sequence: 1, size: manifest.length, sha256: hash(manifest) };
  const timestamp = bytes(prior);
  const rotation = 'KQK2.ZGlzcG9zYWJsZQ.ZGlzcG9zYWJsZQ';
  f.bucket.seed(`${base}/manifest.json`, manifest);
  f.bucket.seed(`${base}/manifest.json.sig`, f.seal('manifest', 'content', manifest, f.keys.content));
  f.bucket.seed(`${base}/timestamp.json`, timestamp);
  f.bucket.seed(`${base}/timestamp.json.sig`, rotation + '\n' + f.seal('timestamp', 'content', timestamp));
  const result = await f.run();
  assert.equal(result[1].status, 'refreshed');
  const output = f.bucket.objects.get(`${base}/timestamp.json`).bytes;
  const signature = text(f.bucket.objects.get(`${base}/timestamp.json.sig`).bytes);
  assert.ok(signature.includes(rotation));
  assert.ok(signature.trim().split('\n').some(line => line.startsWith('KQT1.') && verify(null, message('timestamp', 'content', output), f.keys.timestamp.publicKey, Buffer.from(line.slice(5), 'base64url'))));
});

test('rejects overflow and invalid manifest signatures without timestamp writes', async () => {
  for (const mode of ['overflow', 'signature', 'wrong-kind', 'expired', 'mismatch']) {
    const f = fixture({ timestampSequence: mode === 'overflow' ? '18446744073709551615' : '1000' });
    if (mode === 'signature') f.bucket.seed(`${f.base}/manifest.json.sig`, f.seal('manifest', 'release', bytes('tampered'), f.keys.release));
    if (mode === 'wrong-kind' || mode === 'expired') {
      const document = JSON.parse(text(f.bucket.objects.get(`${f.base}/manifest.json`).bytes));
      if (mode === 'wrong-kind') document.kind = 'content';
      else document.expires_at = new Date(NOW - 1).toISOString();
      const body = bytes(document);
      f.bucket.seed(`${f.base}/manifest.json`, body);
      f.bucket.seed(`${f.base}/manifest.json.sig`, f.seal('manifest', 'release', body, f.keys.release));
    }
    if (mode === 'mismatch') {
      const body = bytes(JSON.parse(text(f.bucket.objects.get(`${f.base}/timestamp.json`).bytes)));
      const changed = bytes(text(body).replace(/"sha256":"[a-f0-9]+"/, '"sha256":"' + '0'.repeat(64) + '"'));
      f.bucket.seed(`${f.base}/timestamp.json`, changed);
      f.bucket.seed(`${f.base}/timestamp.json.sig`, f.seal('timestamp', 'release', changed));
    }
    await assert.rejects(f.run(), /Timestamp refresh failed/);
    assert.ok(f.bucket.writes.every(write => write.key.includes('.timestamp-refresher/')));
  }
});

test('rejects the wrong role secret before acquiring a lease', async () => {
  const f = fixture();
  f.env.TIMESTAMP_KEY = f.keys.release.secret;
  await assert.rejects(f.run(), /does not match a pinned timestamp key/);
  assert.equal(f.bucket.writes.length, 0);
});

test('owner provisioning accepts only the pinned timestamp seed and keeps errors generic', () => {
  const timestamp = key();
  const wrong = key();
  assert.equal(validateTimestampKey('# disposable test key\n' + timestamp.secret + '\n', [timestamp.public]).secret, timestamp.secret);
  assert.throws(() => validateTimestampKey(wrong.secret, [timestamp.public]), /does not match/);
  assert.throws(() => validateTimestampKey('invalid'), /Invalid timestamp key file/);
});

test('serializes overlapping scheduled invocations', async () => {
  const f = fixture();
  const results = await Promise.all([f.run(), f.run()]);
  assert.equal(results.filter(result => result[0].status === 'another_refresh_running').length, 1);
});

test('signature-only interruption leaves the old body valid and can be retried', async () => {
  const f = fixture();
  const old = f.bucket.objects.get(`${f.base}/timestamp.json`).bytes;
  f.bucket.beforePut = key => {
    if (key === `${f.base}/timestamp.json`) throw new Error('simulated interruption');
  };
  await assert.rejects(f.run());
  assert.ok(verifies(f, old));
  f.bucket.beforePut = null;
  await f.run();
  assert.ok(verifies(f));
});

test('conditional writes preserve a concurrently published timestamp', async () => {
  for (const object of ['timestamp.json.sig', 'timestamp.json']) {
    const f = fixture();
    f.bucket.beforePut = key => {
      if (key === `${f.base}/${object}`) f.bucket.seed(key, 'concurrent publisher');
    };
    await assert.rejects(f.run());
    assert.equal(text(f.bucket.objects.get(`${f.base}/${object}`).bytes), 'concurrent publisher');
  }
});

test('aborts before writing if the manifest changes during verification', async () => {
  const f = fixture();
  f.bucket.beforeHead = key => {
    if (key === `${f.base}/manifest.json`) f.bucket.seed(key, 'concurrent manifest');
  };
  await assert.rejects(f.run());
  assert.ok(f.bucket.writes.every(write => write.key.includes('.timestamp-refresher/')));
});

test('native Rust publisher accepts Worker timestamps and signature unions', { skip: !process.env.KHANDAQ_PUBLISH_BIN }, async () => {
  const f = fixture();
  const root = mkdtempSync(join(tmpdir(), 'khandaq-worker-interop-'));
  const bin = process.env.KHANDAQ_PUBLISH_BIN;
  const run = args => execFileSync(bin, args, { encoding: 'utf8' });
  try {
    for (const role of ['release', 'timestamp']) {
      writeFileSync(join(root, `${role}.key`), f.keys[role].secret + '\n', { mode: 0o600 });
      writeFileSync(join(root, `${role}.pub`), f.keys[role].public + '\n');
    }
    const pkg = join(root, 'fixture.pkg');
    writeFileSync(pkg, 'disposable interoperability fixture');
    run(['release', '--key', join(root, 'release.key'), '--channel', 'stable', '--sequence', '18446744073709551615', '--version', '1.0.0', '--out', root, '--package', `macos-universal:pkg:${pkg}:5RYFRF633G`]);
    const channel = join(root, 'stable');
    run(['timestamp', '--kind', 'release', '--dir', channel, '--key', join(root, 'timestamp.key'), '--sequence', '9007199254740993']);
    for (const name of readdirSync(channel).filter(name => name.endsWith('.json') || name.endsWith('.sig'))) f.bucket.seed(`${f.base}/${name}`, readFileSync(join(channel, name)));
    // The native issuer timestamps the fixture at the actual current time.
    await refreshAll(f.env, { now: Date.now(), trust: f.trust });
    for (const name of ['timestamp.json', 'timestamp.json.sig']) writeFileSync(join(channel, name), f.bucket.objects.get(`${f.base}/${name}`).bytes);
    const result = run(['verify', '--kind', 'release', '--dir', channel, '--channel', 'stable', '--keys', join(root, 'release.pub'), '--timestamp-keys', join(root, 'timestamp.pub')]);
    assert.match(result, /artifacts verified/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('Cloudflare workerd refreshes exact uint64 metadata through real local R2', { skip: !process.env.CLOUDFLARE_TOOLS_DIR }, async () => {
  const modules = join(process.env.CLOUDFLARE_TOOLS_DIR, 'node_modules');
  const { Miniflare, convertV4MiniflareOptions, Log, LogLevel } = await import(pathToFileURL(join(modules, 'miniflare/dist/src/index.js')));
  const { build } = await import(pathToFileURL(join(modules, 'esbuild/lib/main.js')));
  const f = fixture({ sequence: '18446744073709551615', timestampSequence: '9007199254740993' });
  const source = fileURLToPath(new URL('./worker.mjs', import.meta.url));
  // Only this disposable test entry point has an HTTP handler. Production is cron-only.
  const entry = `import { refreshAll } from ${JSON.stringify(source)};
    export default { async fetch(request, env) {
      return Response.json(await refreshAll(env, { now: ${f.now}, trust: ${JSON.stringify(f.trust)} }));
    } };`;
  const bundle = await build({ stdin: { contents: entry, resolveDir: fileURLToPath(new URL('.', import.meta.url)) }, bundle: true, minify: true, format: 'esm', write: false });
  const mf = new Miniflare(convertV4MiniflareOptions({
    modules: true, script: bundle.outputFiles[0].text,
    compatibilityDate: '2026-11-18', r2Buckets: ['UPDATES'],
    bindings: { TIMESTAMP_KEY: f.env.TIMESTAMP_KEY, UPDATE_PREFIX: 'al-khandaq', CHANNELS: ['stable'] },
    log: new Log(LogLevel.ERROR), cf: false,
  }));
  try {
    const bucket = await mf.getR2Bucket('UPDATES');
    for (const [name, object] of f.bucket.objects) await bucket.put(name, object.bytes);
    for (let iteration = 0; iteration < 5; iteration++) {
      const response = await mf.dispatchFetch('http://localhost/');
      assert.equal(response.status, 200, await response.clone().text());
      const body = await (await bucket.get(`${f.base}/timestamp.json`)).text();
      assert.match(body, /"sequence": 18446744073709551615/);
      assert.match(body, new RegExp('"sequence": ' + (9007199254740994n + BigInt(iteration))));
      const signature = await (await bucket.get(`${f.base}/timestamp.json.sig`)).text();
      f.bucket.seed(`${f.base}/timestamp.json`, body);
      f.bucket.seed(`${f.base}/timestamp.json.sig`, signature);
      assert.ok(verifies(f));
    }
  } finally {
    await mf.dispose();
  }
});
