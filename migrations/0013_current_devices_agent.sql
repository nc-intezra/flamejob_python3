-- Link the live device snapshot to the agent that reports it, so deleting an
-- agent (retiring a replaced or unused host) also drops its GPUs from the
-- current-device snapshot / fleet view, not just from the agents list.
--
-- Agent telemetry sets agent_id; the server's own local-collector devices leave
-- it NULL (they belong to no agent and must never cascade). metric_samples
-- (append-only history) is intentionally left keyed by name only.
ALTER TABLE current_devices
  ADD COLUMN agent_id uuid REFERENCES agents(id) ON DELETE CASCADE;

CREATE INDEX ix_current_devices_agent ON current_devices(agent_id);
