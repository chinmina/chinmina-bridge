# Token vending during a Valkey outage

With `CACHE_TYPE=valkey`, the bridge now connects on first use. Startup still checks address structure and initializes IAM configuration and encryption keys. Readiness does not prove connectivity, TLS or authentication. After a deployment, request a token twice and check for a cache hit, especially after credential changes. There are no new settings.

Each Valkey operation has a 200 ms context budget or the caller's earlier deadline. Dial and socket timeouts are also 200 ms. Automatic read retries are disabled. The budget does not cover GitHub, Buildkite, AWS credential retrieval or the entire HTTP request. Concurrent callers can share the first connection attempt. Cluster discovery is retained.

A connection or command failure opens a circuit per cache instance. During the next second, reads, writes and invalidations return errors immediately. The next operation probes Valkey while other callers bypass it. Success (including a missing key) restores normal caching. Failure starts another cooldown. A cancelled caller alone does not trip a healthy circuit. Serialization and decryption errors do not trip it either.

The bridge still checks repository scope and uses the same generation and app keys, TTL and encryption strategy. Valkey's tracked client cache is tied to each connection. There is no independent memory copy that could outlive invalidations. Failed deletes and writes are not replayed, so pre-outage entries may remain until replacement or expiry.

## Monitoring

- New structured log `valkey circuit transition`: `state=open` (WARN), `state=half_open` (INFO, probing) and `state=closed` (INFO, recovered). These are transitions, not a heartbeat. A quiet instance needs traffic to recover. Check the accompanying cache failure warning for the cause. Repeated `valkey circuit open` warnings indicate skipped work, not new connection failures.
- Metric and span names and attributes are unchanged. `cache.type=distributed` still includes tracked local hits. `cache.operations` with `cache.status=error` and `token.cache.outcome` with `token.cache.result=error` now include bypassed operations and lookups respectively. `cache.operation.duration` and the corresponding span durations include fast rejections, so low latency alone does not imply recovery.
- Expect more GitHub token mints and warning logs throughout an outage. Check GitHub rate-limit headroom against peak uncached traffic before maintenance. Afterward, confirm a closed transition and returning hits. Persistent failures can indicate incorrect credentials, certificates or a slow endpoint rather than maintenance.
