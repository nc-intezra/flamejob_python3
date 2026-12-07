-- flamejob v2.7.0 Phase 1 — job lineage (re-run / extend).
--
-- A re-run clones a job with overrides into a NEW job holding a fresh keyspace;
-- `parent_job_id` records which job it was derived from so `GET /jobs/{id}/lineage`
-- can walk the ancestry (ids + key config + searched keyspace per ancestor), and
-- the queue can badge a row as "re-run of #N".
--
-- Additive and forward-only (migration immutability): one nullable self-FK plus a
-- nullable discriminator, no drop/rename/retype. Mirrors the 0012 idiom
-- (`preempted_by_job_id uuid REFERENCES jobs(id) ON DELETE SET NULL`).
--
-- ON DELETE SET NULL (not CASCADE): deleting a parent job must orphan the child,
-- never delete it — a re-run is an independent job with its own keyspace and
-- results. The child simply loses its lineage pointer.

ALTER TABLE jobs
  -- The job this one was cloned from via re-run/extend. NULL for an original
  -- submit. Self-referential; SET NULL on parent delete so a child is never
  -- cascaded away with its parent.
  ADD COLUMN parent_job_id uuid REFERENCES jobs(id) ON DELETE SET NULL,
  -- How this job was derived: 'rerun' (clone with overrides) | 'extend' (a
  -- length/mask extension) | NULL (original submit). Kept as text (not an enum)
  -- to stay additive, matching the 0012 `preempt_state` idiom.
  ADD COLUMN lineage_kind text;

-- The lineage walk and any "children of #N" lookup filter on parent_job_id;
-- index it like 0013 indexed current_devices(agent_id).
CREATE INDEX ix_jobs_parent ON jobs(parent_job_id);
