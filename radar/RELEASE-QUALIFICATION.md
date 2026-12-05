# Huntxr integrated release qualification

Scope: integrate telemetry integrity and capacity instrumentation (PR #8), local access control (PR #9), capability authorization (PR #11), and durable authorization state (PR #12). This is an internal release candidate, not a production authorization.

## Required acceptance evidence

| Gate | Required evidence |
| --- | --- |
| Source integration | Review exact candidate commit; no unresolved overlapping changes, missing files or undocumented runtime changes. |
| Reproducible install | Node.js 22.13 or later, exact version recorded; npm ci from radar; dependency and secret review. |
| Automated regression | npm test on exact candidate; retain CI run and results, including UTF-8 boundaries, telemetry load, HTTP roles, HX-ACT, concurrent durable replay and tamper detection. |
| Local operator deployment | Provision operator and optional viewer tokens via protected service configuration; start on loopback; verify 401, viewer 403 on assessment, operator success and dashboard browser behavior. Do not expose HTTP Basic to remote clients. |
| Live sensor and provider | Run npm run verify:suricata on an authorized supported host; verify approved Genyxis address ownership, targeted Solana feed, interruption and recovery, quiet-account status, observed message size histogram and resource consumption. No addresses must leave chain monitoring idle. |
| Persistent state | Use isolated pilot storage and protected HMAC key. Verify backup/recovery, independently retained checkpoints, disk failure, clock failure and emergency halt behavior. |
| Deployment artifact | Record candidate commit, runtime, dependencies, configuration, install/start/stop procedure and rollback. Do not overwrite an existing deployment without backup and controlled migration. |
| Independent review | Review security boundaries and residual risks before production approval. |

## Scope limits

The active response executor, durable multi-host state, remote identity/session management, authenticated administrative control, independent checkpoint publication and operational evidence pipeline are not delivered by this candidate. HX-ACT verifies a proposed response plan; it does not execute one. The 256 KiB limit protects application parsing, not transport buffering; the synthetic benchmark is not a mainnet throughput guarantee. No automatic deployment, credential generation in source, or modification of Genyxis live infrastructure is authorized by this file.

### 2026-12-04 local qualification checkpoint

- Ubuntu/WSL Node v22.23.5: 67/67 regression tests passed before the explicit provider-error traversal bound was added. After that change, all eight asset-scope and telemetry-integrity tests passed on Ubuntu and Windows Node v26.13.0.
- Windows full-suite baseline: 63/67 passed; three failures concern POSIX file ownership or sensor behavior, and one malformed-message regression was corrected. Native Windows operation is not qualified; preserve POSIX access checks.
- The new error payload bound rejects nesting deeper than 32 or traversal beyond 4096 values rather than relying on runtime-specific JSON serialization stack limits.
- GitHub branch and local HEAD both referenced c3deb988; the Corporate Overwatch working tree and traversal correction were not committed or pushed at this checkpoint. Subsequent Ubuntu full regression on Node v22.23.5 passed 67/67. The running Console's existing authenticated viewer integration returned Corporate Overwatch state observing, verified Fresh-V2 identity program, all three nodes verified, fresh inventory (64 assets), fresh KEV with zero current matches, ready security intake and case store, and sampled integrity. The current sample contained zero identity-program transactions and 68 findings; findings are not proof of compromise. Suricata is not configured. The direct unauthenticated Hunter snapshot returned HTTP 401. This qualifies the observed read-only integration, not an independent security review, a restart of the final candidate, live sensor coverage, or production approval.

A successful automated test run is necessary but is not a replacement for the host, live-feed, recovery and integration acceptance evidence. Production approval remains withheld until the applicable requirements are verified and the authorized release decision is recorded.
