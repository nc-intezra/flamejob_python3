-- flamejob v2.7.0 Phase 2 — speculative-chunk link + exact chunk dispatch time.
--
-- Additive, forward-only, next-number (migration head at v2.6.0 is 0013; this is
-- the next after Phase-1's 0014_job_lineage — see the note below if ordering
-- changes). Immutability invariant (build plan §5): nothing dropped/renamed/
-- retyped. All three columns default false/NULL so every existing and pre-0015
-- `tasks` row reads as a plain, non-speculative reservoir chunk with no recorded
-- start time (the MIN_RUN_SECS guard treats NULL started_at as "not yet proven
-- long-running", i.e. conservatively not re-sliceable).
--
-- NUMBERING NOTE: the build plan assigns lineage 0014 (Phase 1) and this 0015.
-- If this merges BEFORE Phase-1's 0014_job_lineage, renumber this to the current
-- head + 1 (it has no hard dependency on 0014 — different table, no FK to jobs
-- columns added there). Do NOT renumber an already-applied migration.

ALTER TABLE tasks
  -- A speculative tail re-slice (D2): a fresh --skip/--limit over the tail of a
  -- still-running chunk. Bounded overlap with its parent; the coverage ledger
  -- (done rows) makes exhaustion idempotent. The reservoir draw path writes
  -- speculative = false explicitly.
  ADD COLUMN speculative     boolean NOT NULL DEFAULT false,
  -- The running chunk this tail was carved from (for cancel-the-loser + audit).
  -- ON DELETE SET NULL so retiring the parent row never orphan-blocks the child;
  -- a NULL parent reads as a plain (non-speculative) chunk.
  ADD COLUMN parent_task_id  uuid NULL REFERENCES tasks(id) ON DELETE SET NULL,
  -- Exact wall-clock time the chunk transitioned to `running` (the scheduler sets
  -- it on dispatch). The MIN_RUN_SECS speculative guard uses now() - started_at,
  -- NOT updated_at: progress writes (consume()) bump updated_at every telemetry
  -- frame, so now() - updated_at is always small while a chunk runs and the guard
  -- would be effectively disabled. NULL = never started running yet.
  ADD COLUMN started_at      timestamptz NULL;

-- Find a parent's live speculative children cheaply (cancel-the-loser scans by
-- parent); partial on `speculative` keeps the index to the handful of re-slices.
CREATE INDEX ix_tasks_spec_parent ON tasks(parent_task_id) WHERE speculative;
