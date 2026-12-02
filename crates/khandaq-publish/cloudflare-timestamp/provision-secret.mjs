import { readFileSync } from 'node:fs';
import { createPrivateKey, createPublicKey, createHash } from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import { createInterface } from 'node:readline/promises';
import { fileURLToPath } from 'node:url';
import productionKeys from './public-keys.json' with { type: 'json' };

export function validateTimestampKey(contents, pins = productionKeys.timestamp) {
  const lines = contents.split(/\r?\n/).map(line => line.trim()).filter(line => line && !line.startsWith('#'));
  if (lines.length !== 1 || !/^KQS1\.[A-Za-z0-9_-]{43}$/.test(lines[0])) throw new Error('Invalid timestamp key file');
  const seed = Buffer.from(lines[0].slice(5), 'base64url');
  if (seed.length !== 32 || seed.toString('base64url') !== lines[0].slice(5)) throw new Error('Invalid timestamp key encoding');
  const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), type: 'pkcs8', format: 'der' });
  const publicBytes = createPublicKey(privateKey).export({ type: 'spki', format: 'der' }).subarray(-32);
  seed.fill(0);
  if (!pins.includes(publicBytes.toString('base64'))) throw new Error('This file does not match the configured timestamp public key');
  return { secret: lines[0], id: createHash('sha256').update(publicBytes).digest('hex').slice(0, 8) };
}

async function main() {
  const [keyPath, wrangler] = process.argv.slice(2);
  const volume = keyPath?.match(/^\/Volumes\/[^/]+(?=\/)/)?.[0];
  if (!volume || !wrangler || !process.stdin.isTTY) throw new Error('Run interactively with a USB key-file path and the Wrangler executable path');
  const terminal = createInterface({ input: process.stdin, output: process.stdout });
  try {
    const confirmation = await terminal.question('Disconnect networking and connect the USB drive. Type READY when complete: ');
    if (confirmation.trim() !== 'READY') throw new Error('Key transfer cancelled');
    const key = validateTimestampKey(readFileSync(keyPath, 'utf8'));
    console.log(`Validated timestamp key ${key.id}. Ejecting ${volume}.`);
    execFileSync('/usr/sbin/diskutil', ['eject', volume], { stdio: 'inherit' });
    await terminal.question('USB ejected. Reconnect networking, then press Enter to upload the timestamp secret: ');
    terminal.close();
    const config = fileURLToPath(new URL('./wrangler.jsonc', import.meta.url));
    const child = spawn(wrangler, ['secret', 'put', 'TIMESTAMP_KEY', '--config', config], {
      stdio: ['pipe', 'inherit', 'inherit'],
      env: { ...process.env, WRANGLER_SEND_METRICS: 'false' },
    });
    child.stdin.on('error', () => {});
    child.stdin.end(key.secret + '\n');
    key.secret = '';
    const exitCode = await new Promise((resolve, reject) => {
      child.once('error', reject);
      child.once('exit', code => resolve(code));
    });
    if (exitCode !== 0) throw new Error('Cloudflare secret upload failed. Re-run this helper after resolving the CLI error');
    console.log('Timestamp secret uploaded. The helper process is exiting.');
  } finally {
    terminal.close();
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
