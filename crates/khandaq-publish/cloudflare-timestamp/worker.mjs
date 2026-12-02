import productionKeys from './public-keys.json' with { type: 'json' };

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const DAY = 86_400_000;
const MAX_U64 = (1n << 64n) - 1n;
const MAX_SIGNATURE = 16 * 1024;
const LEASE_MS = 60 * 60 * 1000;
const FRESH = 'public, max-age=60, must-revalidate';

function requireValue(condition, message) {
  if (!condition) throw new Error(message);
}

function concatenate(...parts) {
  const result = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function encode64(bytes) {
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function decode64(text, size) {
  const bytes = Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), character => character.charCodeAt(0));
  const canonical = text.replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
  requireValue(bytes.length === size && encode64(bytes) === canonical, 'Invalid key or signature encoding');
  return bytes;
}

async function digest(bytes) {
  return [...new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))].map(value => value.toString(16).padStart(2, '0')).join('');
}

function parseDocument(bytes) {
  return JSON.parse(decoder.decode(bytes), (name, value, context) => {
    if (name === 'sequence' && typeof value === 'number' && /^\d+$/.test(context?.source ?? '')) {
      return BigInt(context.source);
    }
    return value;
  });
}

function sequence(value) {
  requireValue(typeof value === 'bigint' && value >= 0n && value <= MAX_U64, 'Invalid uint64 sequence');
  return value;
}

function date(value) {
  requireValue(typeof value === 'string' && Number.isFinite(Date.parse(value)), 'Invalid signed date');
  return Date.parse(value);
}

function signatures(text, prefix) {
  const values = [];
  const rotations = [];
  for (const line of text.split(/\r?\n/).map(value => value.trim()).filter(value => value && !value.startsWith('#'))) {
    if (line.startsWith(prefix + '.')) {
      values.push({ line, bytes: decode64(line.slice(prefix.length + 1), 64) });
    } else if (/^KQK2\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){1,4}$/.test(line)) {
      rotations.push(line);
    } else {
      throw new Error('Unknown signature-file line');
    }
  }
  requireValue(values.length > 0 && rotations.length <= 8, 'Invalid signature envelope');
  return { values, rotations };
}

async function importPublicKeys(encoded) {
  requireValue(Array.isArray(encoded) && encoded.length > 0, 'Missing public trust keys');
  return Promise.all(encoded.map(async value => {
    const bytes = decode64(value, 32);
    return { bytes, key: await crypto.subtle.importKey('raw', bytes, 'Ed25519', false, ['verify']) };
  }));
}

async function validSignatures(envelope, keys, message) {
  const valid = [];
  for (const signature of envelope.values) {
    for (const key of keys) {
      if (await crypto.subtle.verify('Ed25519', key.key, signature.bytes, message)) {
        valid.push(signature.line);
        break;
      }
    }
  }
  requireValue(valid.length > 0, 'No pinned key verifies the signature');
  return valid;
}

function signedMessage(role, kind, bytes) {
  return concatenate(encoder.encode(`khandaq-update-${role}-v1\0${kind}\0`), bytes);
}

async function signer(secret, timestampKeys) {
  requireValue(typeof secret === 'string', 'Missing TIMESTAMP_KEY secret');
  const lines = secret.split(/\r?\n/).map(line => line.trim()).filter(line => line && !line.startsWith('#'));
  requireValue(lines.length === 1 && /^KQS1\.[A-Za-z0-9_-]{43}$/.test(lines[0]), 'Invalid TIMESTAMP_KEY secret');
  const seed = decode64(lines[0].slice(5), 32);
  const prefix = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);
  const key = await crypto.subtle.importKey('pkcs8', concatenate(prefix, seed), 'Ed25519', false, ['sign']);
  const probe = encoder.encode('khandaq-timestamp-key-check-v1');
  const proof = await crypto.subtle.sign('Ed25519', key, probe);
  for (const pinned of timestampKeys) {
    if (await crypto.subtle.verify('Ed25519', pinned.key, proof, probe)) return { key, id: (await digest(pinned.bytes)).slice(0, 8) };
  }
  throw new Error('The secret does not match a pinned timestamp key');
}

async function readObject(bucket, key, maximum) {
  const object = await bucket.get(key);
  if (!object) return null;
  requireValue(object.size <= maximum, 'Channel object exceeds protocol size limit');
  const bytes = new Uint8Array(await object.arrayBuffer());
  requireValue(bytes.length <= maximum, 'Channel object exceeds protocol size limit');
  return { key, etag: object.etag, bytes };
}

async function takeLease(bucket, key, now) {
  const previous = await readObject(bucket, key, 1024);
  if (previous) {
    const lease = JSON.parse(decoder.decode(previous.bytes));
    requireValue(Number.isFinite(lease.expires_at), 'Invalid refresher lease');
    if (lease.expires_at > now) return null;
  }
  const id = crypto.randomUUID();
  const object = await bucket.put(key, JSON.stringify({ id, expires_at: now + LEASE_MS }), {
    onlyIf: previous ? { etagMatches: previous.etag } : { etagDoesNotMatch: '*' },
    httpMetadata: { contentType: 'application/json', cacheControl: 'no-store' },
  });
  return object ? { key, id, etag: object.etag } : null;
}

async function releaseLease(bucket, lease) {
  await bucket.put(lease.key, JSON.stringify({ id: lease.id, expires_at: 0 }), {
    onlyIf: { etagMatches: lease.etag },
    httpMetadata: { contentType: 'application/json', cacheControl: 'no-store' },
  });
}

async function refreshChannel(bucket, prefix, kind, channel, keys, signingKey, now) {
  const base = `${prefix}/${kind === 'content' ? 'content/' : ''}${channel}`;
  const manifest = await readObject(bucket, `${base}/manifest.json`, 256 * 1024);
  if (!manifest) return { kind, channel, status: 'unpublished' };
  const [manifestSignature, timestamp, timestampSignature] = await Promise.all([
    readObject(bucket, `${base}/manifest.json.sig`, MAX_SIGNATURE),
    readObject(bucket, `${base}/timestamp.json`, 16 * 1024),
    readObject(bucket, `${base}/timestamp.json.sig`, MAX_SIGNATURE),
  ]);
  requireValue(manifestSignature && timestamp && timestampSignature, 'Published channel is incomplete');
  const manifestEnvelope = signatures(decoder.decode(manifestSignature.bytes), 'KQM1');
  await validSignatures(manifestEnvelope, keys[kind], signedMessage('manifest', kind, manifest.bytes));
  const target = parseDocument(manifest.bytes);
  requireValue(target.schema === 2 && target.kind === kind && target.channel === channel, 'Unexpected manifest schema, kind or channel');
  const targetSequence = sequence(target.sequence);
  const issued = date(target.issued_at);
  const expires = date(target.expires_at);
  requireValue(issued <= now + DAY && expires > now && expires > issued && expires - issued <= 365 * DAY, 'Manifest validity check failed');

  const envelope = signatures(decoder.decode(timestampSignature.bytes), 'KQT1');
  const previousSignatures = await validSignatures(envelope, keys.timestamp, signedMessage('timestamp', kind, timestamp.bytes));
  const previous = parseDocument(timestamp.bytes);
  requireValue(previous.schema === 1 && previous.role === 'timestamp' && previous.for === kind && previous.channel === channel, 'Unexpected timestamp schema, role, kind or channel');
  const previousSequence = sequence(previous.sequence);
  requireValue(date(previous.issued_at) <= now + DAY && date(previous.expires_at) > date(previous.issued_at) && date(previous.expires_at) - date(previous.issued_at) <= 8 * DAY, 'Timestamp validity check failed');
  const hash = await digest(manifest.bytes);
  requireValue(previous.manifest && sequence(previous.manifest.sequence) === targetSequence && previous.manifest.size === manifest.bytes.length && previous.manifest.sha256 === hash, 'Timestamp and manifest disagree');

  const nextSequence = previousSequence + 1n > BigInt(Math.floor(now / 1000)) ? previousSequence + 1n : BigInt(Math.floor(now / 1000));
  sequence(nextSequence);
  const next = {
    schema: 1, role: 'timestamp', for: kind, channel,
    sequence: nextSequence,
    issued_at: new Date(now).toISOString(),
    expires_at: new Date(now + 7 * DAY).toISOString(),
    manifest: { sequence: targetSequence, size: manifest.bytes.length, sha256: hash },
  };
  // Emit exact uint64 JSON numbers, including values above JavaScript's safe-integer range.
  const text = JSON.stringify(next, (_name, value) => typeof value === 'bigint' ? value.toString() : value, 2)
    .replace(/"sequence": "(\d+)"/g, '"sequence": $1') + '\n';
  const bytes = encoder.encode(text);
  const signature = 'KQT1.' + encode64(new Uint8Array(await crypto.subtle.sign('Ed25519', signingKey.key, signedMessage('timestamp', kind, bytes))));
  // Both the previous body and the replacement verify throughout a partial write or retry.
  const signatureText = [...envelope.rotations, ...new Set([...previousSignatures, signature])].join('\n') + '\n';
  requireValue(encoder.encode(signatureText).length <= MAX_SIGNATURE, 'Timestamp signature file exceeds protocol limit');
  const [currentManifest, currentSignature] = await Promise.all([bucket.head(manifest.key), bucket.head(manifestSignature.key)]);
  requireValue(currentManifest?.etag === manifest.etag && currentSignature?.etag === manifestSignature.etag, 'Manifest changed during refresh');
  const signatureWrite = await bucket.put(timestampSignature.key, signatureText, {
    onlyIf: { etagMatches: timestampSignature.etag },
    httpMetadata: { contentType: 'text/plain; charset=utf-8', cacheControl: FRESH },
  });
  requireValue(signatureWrite, 'Timestamp signature changed during refresh');
  const timestampWrite = await bucket.put(timestamp.key, bytes, {
    onlyIf: { etagMatches: timestamp.etag },
    httpMetadata: { contentType: 'application/json', cacheControl: FRESH },
  });
  requireValue(timestampWrite, 'Timestamp changed during refresh');
  return { kind, channel, status: 'refreshed', sequence: nextSequence.toString(), key_id: signingKey.id, fresh_until: next.expires_at, manifest_expires_at: target.expires_at };
}

export async function refreshAll(env, { now = Date.now(), trust = productionKeys, kinds = ['release', 'content'] } = {}) {
  const prefix = env.UPDATE_PREFIX ?? 'al-khandaq';
  const channels = env.CHANNELS ?? ['stable'];
  requireValue(/^[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/.test(prefix), 'Invalid update prefix');
  requireValue(Array.isArray(channels) && channels.length > 0 && channels.length <= 8 && channels.every(channel => /^[A-Za-z0-9_-]{1,64}$/.test(channel)), 'Invalid channel configuration');
  requireValue(Array.isArray(kinds) && kinds.length > 0 && kinds.length <= 2 && kinds.every(kind => kind === 'release' || kind === 'content'), 'Invalid refresh kinds');
  const keys = {
    release: kinds.includes('release') ? await importPublicKeys(trust.release) : [],
    content: kinds.includes('content') ? await importPublicKeys(trust.content) : [],
    timestamp: await importPublicKeys(trust.timestamp),
  };
  const signingKey = await signer(env.TIMESTAMP_KEY, keys.timestamp);
  const lease = await takeLease(env.UPDATES, `${prefix}/.timestamp-refresher/lease.json`, now);
  if (!lease) return [{ status: 'another_refresh_running' }];
  const results = [];
  const failed = [];
  try {
    for (const channel of new Set(channels)) {
      for (const kind of new Set(kinds)) {
        try {
          const result = await refreshChannel(env.UPDATES, prefix, kind, channel, keys, signingKey, now);
          results.push(result);
          console.log(JSON.stringify({ event: 'timestamp_refresh', ...result }));
        } catch (error) {
          failed.push(`${kind}/${channel}`);
          console.error(JSON.stringify({ event: 'timestamp_refresh_failed', kind, channel, error: error.message }));
        }
      }
    }
  } finally {
    await releaseLease(env.UPDATES, lease);
  }
  requireValue(failed.length === 0, 'Timestamp refresh failed for ' + failed.join(', '));
  return results;
}

export async function refreshScheduled(controller, env, options = {}) {
  const schedules = env.SCHEDULE_KINDS;
  if (!schedules) return refreshAll(env, options);
  requireValue(typeof schedules === 'object' && !Array.isArray(schedules) && Object.hasOwn(schedules, controller.cron), 'Unconfigured timestamp schedule');
  return refreshAll(env, { ...options, kinds: schedules[controller.cron] });
}

export default {
  async scheduled(controller, env) {
    await refreshScheduled(controller, env);
  },
};
