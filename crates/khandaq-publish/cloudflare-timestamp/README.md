# Daily update freshness on Cloudflare

This cron-only Worker refreshes seven-day timestamps for already-signed release
and content manifests in the `khandaq-downloads` R2 bucket. The owner selected
Cloudflare for daily refresh on 2026-11-18. The Worker is deployed with its
timestamp secret, and production scheduled refreshes have been verified through
the public channel and the installed Mac agent.

## Configuration

- Worker `khandaq-timestamp-refresh`
- R2 binding `UPDATES` to `khandaq-downloads`
- Prefix `al-khandaq`, channel `stable`
- Release schedule `0 3 * * *`, daily at 03:00 UTC, 04:00 Warsaw in winter and 05:00 in summer
- Content schedule `5 3 * * *`, five minutes after the release refresh
- `SCHEDULE_KINDS` routes each configured cron to its own kind. Unknown schedules
  are rejected; a configuration without this map retains the original both-kind behavior.
- Secret `TIMESTAMP_KEY`, the KQS1 timestamp seed matching public key `75b14dd2`
- Explicit production release, content and timestamp public pins in `public-keys.json`

The Worker verifies the manifest and previous timestamp before producing a new
record. Missing manifests are logged as `unpublished`. Incomplete published
channels, expired manifests and invalid signatures fail that channel. An expired
previous timestamp can be refreshed if its signature and manifest binding verify.
The separate manifest expiry continues to apply.

The refresher reads small metadata objects and writes timestamps through its R2
binding. A conditional one-hour lease serializes overlapping invocations. Cloudflare
scheduled handlers have a 15-minute wall limit. Conditional object writes preserve
concurrent publisher changes. A signature union covers the previous and replacement
timestamp during interrupted writes. A normal completed refresh retains two
timestamp signatures, preventing unbounded daily growth.

Public pins must be updated during signing-key rotation. The Worker preserves
existing KQK2 timestamp rotation statements for clients. The operator must deploy
the newly authorized public pins before switching signers.

## Validate

Use Node 22 or newer with support for JSON.parse source context, and Wrangler
4.164.0. Install the CLI into a task-specific tools directory, then run from the
repository root. `TOOLS` below identifies that directory.

```sh
npm install --prefix "$TOOLS" --no-audit --no-fund wrangler@4.164.0
node --test crates/khandaq-publish/cloudflare-timestamp/worker.test.mjs
"$TOOLS/node_modules/.bin/wrangler" deploy --dry-run \
  --config crates/khandaq-publish/cloudflare-timestamp/wrangler.jsonc
```

For the workerd/local-R2 and native Rust interoperability tests, supply
`CLOUDFLARE_TOOLS_DIR="$TOOLS"` and `KHANDAQ_PUBLISH_BIN` pointing to a built
`khandaq-publish` executable. These tests use disposable keys. The runtime test's
HTTP handler exists only inside its generated local test bundle.

## Deploy

1. Run `wrangler login` in the owner's Terminal and approve Cloudflare's browser
   authorization. The S3-scoped R2 token supplies object uploads. Worker deployment
   uses Wrangler's Cloudflare authorization.
2. Run `wrangler deploy --config crates/khandaq-publish/cloudflare-timestamp/wrangler.jsonc`.
3. The owner runs `provision-secret.mjs` interactively. Its first argument is
   `/Volumes/adata/Al-Khandaq-Mac-Key-Setup-20261117/keys/private/update-timestamp.key`.
   Its second argument is the absolute Wrangler executable path. The helper asks
   the owner to disconnect networking and attach the USB, reads only this timestamp
   file, derives and verifies its public key, and ejects the USB. After the owner
   reconnects, it pipes the seed to `wrangler secret put TIMESTAMP_KEY` over stdin
   and exits. The secret remains in process memory until exit and is stored as a
   Cloudflare Worker secret. The helper creates no private-key staging file.
4. Verify a first scheduled invocation in Cloudflare logs and download both
   timestamp objects through the public channel URL. Run native `khandaq-publish
   verify` against the channel with production public pins and compare both
   package hashes with the signed download checksums.

Check Cloudflare invocation outcomes and CPU usage on the actual account. The
Free plan's per-invocation CPU allowance is 10 milliseconds. The bundle avoids
installer downloads. A local runtime pass alone does not establish production
CPU consumption. The original minified deployment completed three observed production
runs using 6, 9 and 9 milliseconds of CPU, with successful outcomes. Repeat this
measurement after changing channel coverage.

After content publication, the 2026-11-19 03:00 UTC invocation refreshed both
channels successfully but used 20 ms CPU. The two daily invocations now isolate
release and content work, importing only the public keys needed by each. All
15 tests pass, including per-schedule isolation, malformed schedule/kind rejection,
native Rust interoperability and the real workerd/local-R2 test. Three bounded production runs on 2026-11-19 succeeded with 8 ms CPU for
release and 12/7 ms for content. One sample still exceeded the nominal 10 ms
allowance despite its successful outcome; continue monitoring CPU and failures.
The source-isolation change reduces work per invocation but does not establish
a strict CPU ceiling. The daily schedules were restored after those three runs
as code/configuration version `501df7b0-4c1e-4c9f-bdbf-c711308f0d2a`. Code version
`99f9034f-bb4d-456d-a6be-24a5a68db6ea` deployed the split daily configuration.

For a bounded production measurement, use three fixed minute/hour/day/month cron
entries with matching `SCHEDULE_KINDS`, allowing up to 15 minutes for propagation.
Restore the checked-in daily configuration in the same controller's `finally`
block, including on interruption or deployment failure. Restore after the last
test's deadline even if live tail delivery fails; stored invocation logs can be
inspected afterward. Avoid a recurring every-minute test schedule whose delayed
removal could create extra invocations.

The production code version verified on 2026-11-18 is
`76570d10-596d-4fc1-b45f-47cd4c10d4e9`. A temporary two-minute schedule exercised
the production path, then `wrangler triggers deploy` restored `0 3 * * *`.
Native verification accepted the public timestamp and both installer hashes.
The owner's agent completed a fresh signed channel check and reported `up_to_date`.

## Operation

Successful logs contain `timestamp_refresh`, kind, channel, sequence, public key
ID and expiry. Failures contain `timestamp_refresh_failed` and an error. Inspect
daily invocation outcomes and the public expiry before the seven-day window
closes. Cloudflare Cron changes can take up to 15 minutes to propagate.

To pause refresh, remove the cron trigger. To recover, fix the rejected metadata
or configuration and rerun the scheduled job. A crashed job's lease expires after
one hour. The offline `khandaq-publish timestamp` workflow remains available to
the owner. Release/content signatures require their respective signing keys.

Sources are Cloudflare's official [Cron documentation](https://developers.cloudflare.com/workers/configuration/cron-triggers/),
[runtime limits](https://developers.cloudflare.com/workers/platform/limits/),
[Web Crypto API](https://developers.cloudflare.com/workers/runtime-apis/web-crypto/)
and [R2 Workers API](https://developers.cloudflare.com/r2/api/workers/workers-api-reference/).
