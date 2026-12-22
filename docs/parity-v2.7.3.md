# Differences from Rust v2.7.3

Everything not listed here is meant to behave the same. `tools/conformance/` checks that:
14 pure functions agree on random input, and 216 API calls get the same answer except for
the ones listed there. 66 routes were also tried without a login and as each role: both
servers allow and refuse the same ones.

## Defects of the Rust release, fixed here

Each was reproduced with the released binary, except where marked *(from the code)*.

| Rust v2.7.3 | Here |
|---|---|
| A fleet job can end `exhausted` after its first chunk, with the rest of the keyspace never handed out | finished only when all of it was searched |
| A job whose chunks failed is often reported `exhausted`: 56 of 60 in a test where every chunk failed | `error`, with the reason |
| Helping a straggler cancels it too early and the job fails with "no reason was reported" | it is stopped only once its helper covers the rest |
| Hashes uploaded in upper case: the crack is discarded and the job ends `exhausted` | stored |
| `--increment` always fails ("--skip/--limit is not supported"), including *extend with increment* | runs as one chunk |
| Custom charsets (`-1` … `-4`) fail: the size probe drops them | passed to the probe |
| Preempting a job restarts its running chunks from the beginning | continues where the chunk was searched up to ¹ |
| If the server stops while a job is being sized (`assigned`), or while a preempted job's chunks are stopping, the job hangs in that state for good | picked up when the next server starts |
| An AD user whose login name matches a local account takes that account over, `superadmin` included (fixed after the release, PR #82) | refused; accounts match by SID |
| Signing in under a second AD name (UPN, other case) is a 500 (also PR #82) | same account |
| `/docs` needs internet access (fixed after the release, PR #81) | bundled |
| The autoscaler adopts, and may terminate, every instance in the cloud account *(from the code)* | only its own: recorded, or named `fj-<pool>-…` |
| A burst policy sent with a new job skips the permission and sensitivity checks *(from the code)* | dropped; only `/jobs/{id}/scale` sets it |
| A deleted rule file is silently left out *(from the code)* | the job fails and says so |
| Two downloads of one file on an agent write the same partial file *(from the code)* | the second waits |
| Stopping an agent mid-job leaves the GPU fans on manual *(from the code)* | returned to the driver |

¹ With Python agents. A Rust agent doesn't report a gap-free position, so its chunk is
searched again from the start, as before.

## Security changes

From the security audit; decisions recorded in the port plan.

- **FJ-001** the server won't start with the default `jwt_secret` (`FJ_ALLOW_DEV_SECRET=true`
  overrides) or with an unusable `plaintext_key_file`.
- **FJ-007** jobs, hashlists and files can be changed only by their owner or a superadmin.
  Reading stays shared. *Clear finished* clears your own jobs unless you are a superadmin.
- **FJ-009** ten failed logins for one name from one address within five minutes are answered
  with 429.
- **FJ-015** internal errors return a reference number, not database text.
- A mask starting with `-` is refused: hashcat would read it as an option.
- Only a superadmin may grant `superadmin` (the rule Rust adopted in v2.7.2).
- More actions are audited: job, file, hashlist, pool and settings changes.
- Agents delete hashes and plaintext from their disk after each chunk; `fj` keeps its token
  readable only by you.

## Smaller differences

- One leader per database, chosen by a Postgres lock. Further servers on the same database
  answer API calls, refuse agents, and take over if the leader goes.
- `GET /auth/capabilities` is new: the fixed list of what each role may do. It needs no login.
- Unknown jobs and files answer 404 where Rust says 202 or 204. Invalid ids and bodies are
  422 with FastAPI's wording.
- Agents reconnect by themselves, and report cracks as they appear rather than when the chunk
  ends.
- A job whose hashlist is already fully cracked completes at once, and solved hashes are not
  sent to hashcat again.
- Extending a mask past hashcat's 256-character limit is refused.
- `fj login` asks for the password if `--password` is left out, and errors show the server's
  explanation.
- The Windows service needs a Python install; there is no MSI. **It has not been run on
  Windows yet.**
- No `.deb` packages; `deploy/install.sh` replaces them.

## Not included

Unreleased Rust work after v2.7.3, such as optimistic locking for settings (PR #83).
