-- flamejob v2.7.0 Phase 3 — durable cloud instances + instance↔agent correlation
-- + per-hashlist sensitivity flag (mid-flight widen + elastic cloud burst).
--
-- Additive, forward-only, next-number (migration head after Phase-2's
-- 0015_speculative_chunks is 0016). Immutability invariant (build plan §5):
-- nothing dropped/renamed/retyped. Every new column defaults false/NULL so every
-- existing row reads as a plain, non-sensitive, uncorrelated record.
--
-- NUMBERING NOTE: the build plan assigns lineage 0014 (Phase 1), speculative 0015
-- (Phase 2) and this 0016 (Phase 3), stacked in that merge order. If an earlier
-- phase renumbers, bump this to the current head + 1. Do NOT renumber an
-- already-applied migration.

-- ---------------------------------------------------------------------------
-- cloud_instances: the durable record of every GPU instance the burst
-- autoscaler owns. Finishes #53's first deferred item: a process restart no
-- longer loses track of running (paid) instances, so none leak; and it carries
-- `triggering_job_id`/`triggering_actor` for spend attribution + audit, and
-- `spend_estimate` so flamejob can MEASURE real spend instead of hard-coding
-- provider numbers. `agent_id` is filled in by the Hello-echo correlation (the
-- launch-time token the booting agent echoes in its Hello frame), so a
-- termination can target a provably-idle, correlated instance.
CREATE TABLE cloud_instances (
  -- Provider-assigned instance/pod id (opaque; the driver's terminate/list key).
  instance_id      text PRIMARY KEY,
  -- Short provider id for audit (e.g. 'runpod', 'nebius').
  provider         text NOT NULL,
  -- The cloud pool (the `[[cloud.pools]]` name) that owns this instance.
  pool_id          text NOT NULL,
  -- The enrolled agent this instance became, once it dials in and echoes its
  -- launch-time token in Hello. NULL until correlated (or if it never connects).
  -- SET NULL on agent delete so retiring an agent never blocks instance cleanup.
  agent_id         uuid NULL REFERENCES agents(id) ON DELETE SET NULL,
  -- The launch-time correlation token the booting agent echoes in Hello. Opaque,
  -- single-use per instance. NULL for instances adopted from a bare provider list
  -- (pre-0016 / baked-credential agents) that carry no token.
  launch_token     text NULL,
  launched_at      timestamptz NOT NULL DEFAULT now(),
  -- Earliest time this instance may be terminated (the per-instance minimum
  -- lifetime guard, so a spin-up is never paid only to be killed). NULL = no
  -- recorded floor (terminable immediately).
  min_lifetime_until timestamptz NULL,
  -- Lifecycle as last reconciled against the provider: 'pending' | 'running' |
  -- 'stopped'. Text (not an enum) to stay additive, matching the 0012/0014 idiom.
  state            text NOT NULL DEFAULT 'pending',
  -- Running estimate of this instance's spend so far, in whole currency units
  -- (e.g. USD). Measured by the loop; 0 until priced.
  spend_estimate   double precision NOT NULL DEFAULT 0,
  -- The job whose burst triggered this launch, for spend attribution/audit. NULL
  -- for a steady-state pool launch not attributable to one job. SET NULL on job
  -- delete so instance bookkeeping outlives the job.
  triggering_job_id uuid NULL REFERENCES jobs(id) ON DELETE SET NULL,
  -- Who triggered the burst (the scaling actor's user id as text, or 'system' for
  -- the steady-state autoscaler). Text so the system actor needs no users row.
  triggering_actor text NULL
);

-- The autoscaler reconciles live instances per pool each tick; correlation looks
-- up by token on Hello; termination scans a pool's terminable set.
CREATE INDEX ix_cloud_instances_pool  ON cloud_instances(pool_id);
CREATE INDEX ix_cloud_instances_token ON cloud_instances(launch_token) WHERE launch_token IS NOT NULL;
CREATE INDEX ix_cloud_instances_job   ON cloud_instances(triggering_job_id) WHERE triggering_job_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- hashlists.sensitive: the per-hashlist un-burstable flag (build plan §2/§5).
-- Burst can push a running job's remaining keyspace + hash material onto rented
-- third-party GPUs, so a sensitive hashlist must be rejected for cloud/
-- marketplace pools on the SCALE/WIDEN path, not only at submit. Defaults false
-- so every existing hashlist reads as non-sensitive (unchanged behaviour); an
-- operator marks the ones that must never leave on-prem.
ALTER TABLE hashlists
  ADD COLUMN sensitive boolean NOT NULL DEFAULT false;
