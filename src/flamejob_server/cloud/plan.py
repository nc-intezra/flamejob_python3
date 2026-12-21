"""Pure cloud-scaling arithmetic. Port of ``cloud/plan.rs``. All counts are instances."""

from __future__ import annotations

import math
from dataclasses import dataclass, replace

UNCAPPED = (1 << 63) - 1


@dataclass(frozen=True)
class PoolDemand:
    pending: int
    free: int
    owned: int
    min: int  # warm floor
    max: int  # cost ceiling


@dataclass(frozen=True)
class ScalingPlan:
    launch: int = 0
    terminate: int = 0

    def is_noop(self) -> bool:
        return self.launch == 0 and self.terminate == 0


def plan_scaling(d: PoolDemand) -> ScalingPlan:
    """Launch to cover unmet demand, release idle surplus, stay within [min, max]."""
    hi = max(d.max, 0)
    lo = min(max(d.min, 0), hi)
    deficit = d.pending - d.free
    if deficit > 0:
        desired = d.owned + deficit
    else:
        desired = d.owned - min(max(d.free - d.pending, 0), d.owned)
    delta = min(max(desired, lo), hi) - d.owned
    return ScalingPlan(launch=max(delta, 0), terminate=max(-delta, 0))


def job_burst_instances(
    reservoir_chunks: int,
    job_pending_in_pool: int,
    max_instances: int,
    spend_cap: int,
    sensitive: bool,
) -> int:
    """A job's own burst demand, less what the pool aggregate already counts, under
    both cost caps. A sensitive hashlist never bursts."""
    if sensitive:
        return 0
    net = max(reservoir_chunks - max(job_pending_in_pool, 0), 0)
    return min(net, max(max_instances, 0), max(spend_cap, 0))


def spend_cap_instances(max_spend: float, usd_per_hour: float, min_lifetime_secs: int) -> int:
    """How many instances ``max_spend`` covers for their minimum lifetime."""
    if not math.isfinite(max_spend) or max_spend <= 0.0:
        return 0
    if usd_per_hour <= 0.0 or min_lifetime_secs == 0:
        return UNCAPPED  # unpriced pool: only the instance caps apply
    floor_cost = usd_per_hour * (min_lifetime_secs / 3600.0)
    if floor_cost <= 0.0:
        return UNCAPPED
    n = max_spend / floor_cost
    if not math.isfinite(n):
        return 0
    return min(max(math.floor(n), 0), UNCAPPED)


def plan_with_burst(pool: PoolDemand, extra_burst_instances: int) -> ScalingPlan:
    return plan_scaling(replace(pool, pending=pool.pending + max(extra_burst_instances, 0)))
