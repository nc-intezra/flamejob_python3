-- flamejob v2.7.3 — keep the reason a chunk failed, so an errored job can be
-- diagnosed from the dashboard.
--
-- Additive, forward-only, next-number (head was 0016). Nothing dropped, renamed
-- or retyped; every new column is NULL / 0 for existing rows, which read as
-- "no detail recorded" (jobs that failed before this release).

-- tasks: the last failure of each chunk. `last_error` is hashcat's exit code and
-- last output lines (hash material redacted), or the agent's own reason;
-- `last_error_agent` is the agent (or "this server") that reported it;
-- `failures` counts failed attempts of this chunk.
ALTER TABLE tasks
  ADD COLUMN last_error       text,
  ADD COLUMN last_error_agent text,
  ADD COLUMN failures         integer NOT NULL DEFAULT 0;

-- job_history: keep the job's error when "Clear finished" archives it, since its
-- tasks (and their detail) are deleted with the live row.
ALTER TABLE job_history
  ADD COLUMN error text;
