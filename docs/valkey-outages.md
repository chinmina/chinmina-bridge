# Token vending during a Valkey outage

With `CACHE_TYPE=valkey`, the bridge now connects on first use. Startup requires a host and numeric port (1 to 65535) in `VALKEY_ADDRESS` and initializes IAM configuration and encryption keys. Readiness does not prove connectivity, TLS or authentication. After a deployment, request a token twice and check for a cache hit, especially after credential changes. There are no new settings.

Each Valkey operation uses a 200 ms context budget or the caller's earlier deadline. Concurrent callers share the initial connection attempt and can stop waiting independently. Subsequent commands run synchronously with automatic read retries disabled. Cluster discovery is retained.

The operation budget is not a hard latency cap. During a reconnect, the driver can wait for another caller's dial or fetch IAM credentials without observing the request deadline. Dial, socket and IAM credential retrieval each have a 200 ms timeout. A slow dial followed by IAM refresh can therefore take about 400 ms, even with a shorter caller deadline. In a local integration test, a 150 ms dial delay followed by a stalled credential provider took about 354 ms. GitHub and Buildkite calls are outside these budgets.

A connection or command failure opens a circuit per cache instance. During the next second, reads, writes and invalidations return errors immediately. The next operation probes Valkey while other callers bypass it. Read probes bypass the client-side cache. Only a successful server response (including a missing key) restores normal caching. Failure starts another cooldown. A cancelled caller alone does not trip a healthy circuit. If the probe caller cancels, the next request may probe immediately. Serialization and decryption errors do not trip it either.

The bridge still checks repository scope and uses the same generation and app keys, TTL and encryption strategy. Valkey's tracked client cache is tied to each connection. There is no independent memory copy that could outlive invalidations. Failed deletes and writes are not replayed, so pre-outage entries may remain until replacement or expiry.

## Monitoring

- New structured log `valkey circuit transition`: `state=open` (WARN with `reason=timeout`, `network` or `valkey`; INFO with `reason=cancelled` for an abandoned probe), `state=half_open` (INFO, probing) and `state=closed` (INFO, recovered). These are transitions, not a heartbeat. A quiet instance needs traffic to recover. Check the accompanying cache failure warning for the cause. Repeated `valkey circuit open` warnings indicate skipped work, not new connection failures.
- Metric and span names and attributes are unchanged. `cache.type=distributed` still includes tracked local hits. `cache.operations` with `cache.status=error` and `token.cache.outcome` with `token.cache.result=error` now include bypassed operations and lookups respectively. `cache.operation.duration` and the corresponding span durations include fast rejections, so low latency alone does not imply recovery.
- Expect more GitHub token mints and warning logs throughout an outage. Check GitHub rate-limit headroom against peak uncached traffic before maintenance. Afterward, confirm a closed transition and returning hits. Persistent failures can indicate incorrect credentials, certificates or a slow endpoint rather than maintenance.
