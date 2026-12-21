#!/usr/bin/env python3
"""Fuzz the port's pure logic against the Rust release's own source.

    python tools/conformance/compare.py /path/to/flamejob [--cases 20000] [--seed 1]

Builds a small binary that includes the Rust files, sends both sides the same random
inputs, and reports any difference. Needs cargo. One known difference is left out: the
port refuses to extend a mask past hashcat's 256-character limit.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys
from collections import Counter, deque
from collections.abc import Callable
from pathlib import Path
from typing import Any
from uuid import UUID

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))

from flamejob_agent import gpu, xorg  # noqa: E402
from flamejob_api.schemas import FanoutMode  # noqa: E402
from flamejob_core import diagnose, hashcat_exit_meaning, redact_error  # noqa: E402
from flamejob_server import fill_plan, hcargs, rerun_prefill  # noqa: E402
from flamejob_server.cloud import plan  # noqa: E402
from flamejob_server.directory import util  # noqa: E402
from flamejob_server.fairness import Quota  # noqa: E402
from flamejob_server.reservoir import KeyRange  # noqa: E402

R = random.Random()
Json = Any

# ---- the Python side, one function per question ----


def _diags(errors: list[hcargs.Diagnostic]) -> Json:
    return [[d.index, d.token, d.reason] for d in errors]


def _ref(r: hcargs.ResourceRef | None) -> Json:
    return None if r is None else [r.raw, str(r.explicit_id) if r.explicit_id else None]


def _validate(q: Json) -> Json:
    r = hcargs.validate(q["tokens"], q["mode"])
    preview = hcargs.effective_preview(q["mode"], r.normalized)
    return [r.ok, r.normalized, _diags(r.errors), r.error_summary(), preview]


def _parse_full(q: Json) -> Json:
    p = hcargs.parse_full(q["tokens"])
    return [p.ok, p.attack_mode, p.hash_type, _ref(p.wordlist), _ref(p.wordlist2),
            [_ref(r) for r in p.rules], p.mask, p.extra_args, _diags(p.errors), p.error_summary()]


def _diagnose(q: Json) -> Json:
    found = [[d.code, d.title, d.cause, list(d.fixes)] for d in diagnose(q["text"])]
    return [found, redact_error(q["text"])]


def _big(n: int | None) -> str | None:
    return None if n is None else str(n)


def _mask(q: Json) -> Json:
    k = rerun_prefill.mask_keyspace(q["mask"], tuple(q["cards"]))
    return [rerun_prefill.mask_position_count(q["mask"]), _big(k)]


def _extend(q: Json) -> Json:
    style = rerun_prefill.ExtendStyle(
        "increment_from" if q["increment"] else "length_only"
    )
    try:
        p = rerun_prefill.plan_length_extension(
            q["mask"], q["len"], style, tuple(q["cards"]), "#x"
        )
    except ValueError as exc:
        return {"err": str(exc)}
    return [p.plan.mask, p.plan.extra_args, _big(p.new_keyspace), p.provenance]


def _fill(q: Json) -> Json:
    jobs = []
    for j in q["jobs"]:
        rows = [
            fill_plan.TaskRow(UUID(int=r[0]), r[1], r[2], r[3], r[4], r[5],
                              None if r[6] is None else UUID(int=r[6]))
            for r in j["rows"]
        ]
        jobs.append(
            fill_plan.JobSlot(
                job_id=UUID(int=j["id"]), group=j["group"], priority=j["priority"],
                created_at=j["created"],
                fanout=FanoutMode.SINGLE if j["single"] else FanoutMode.SPREAD,
                allowed_agents=(
                    None if j["allowed"] is None else [UUID(int=a) for a in j["allowed"]]
                ),
                rate=fill_plan.pick_rate(j["rate"], 1000),
                pending=deque(
                    (r.id, KeyRange.new(r.offset, r.offset + r.length))
                    for r in rows if r.state == "pending" and r.length > 0
                ),
                reservoir=fill_plan.reservoir_from_rows(rows, j["keyspace"]),
                in_flight_seed=j["seed"], reslice_ready=j["reslice"],
            )
        )
    ids = iter(range(1_000_001, 2_000_000))
    out = fill_plan.plan_fill_pass(
        jobs,
        {UUID(int=a): n for a, n in q["free"]},
        {g: Quota(weight=w, floor=f, ceil=c) for g, w, f, c in q["quotas"]},
        fill_plan.Sizing(q["target"], q["min"], q["max"]),
        0.9, q["capacity"], lambda: UUID(int=next(ids)),
    )
    return [
        [a.job_id.int, a.agent_id.int, a.chunk_id.int, a.range.start, a.range.end,
         a.speculative, None if a.parent is None else a.parent.int, a.adopt]
        for a in out
    ]


def _scale(q: Json) -> Json:
    p = plan.plan_with_burst(plan.PoolDemand(*q["d"]), q["extra"])
    return [p.launch, p.terminate, plan.job_burst_instances(*q["b"], q["sensitive"]),
            plan.spend_cap_instances(q["spend"], q["price"], q["life"])]


def _fan(q: Json) -> Json:
    p, st, out = gpu.FanPolicy(*q["p"]), gpu.FanState(q["start"]), []
    for core, mem in q["temps"]:
        act, pct, st = gpu.decide_fan(p, st, core, mem)
        out.append([act.value, pct])
    return [out, gpu.critical_for(q["rated"], p.target_temp, None)]


def _xorg(q: Json) -> Json:
    g = xorg.parse_gpu_pci(q["listing"])
    return [xorg.render_xorg_conf(g, 28, "1024x768"),
            xorg.render_xorg_service(3, "/c", "/a", "grp", "/x"),
            xorg.render_agent_dropin(3, "/a", True, False), xorg.render_fan_sudoers("usr", "/n")]


def _dir(q: Json) -> Json:
    sub = util.ad_sub_code(q["text"])
    return [util.format_sid(bytes(q["sid"])), util.escape_filter(q["text"]),
            util.describe_bind_error(q["rc"], sub), sub]


PYTHON: dict[str, Callable[[Json], Json]] = {
    "tokenize": lambda q: hcargs.tokenize(q["raw"]),
    "validate": _validate,
    "parse_full": _parse_full,
    "diagnose": _diagnose,
    "exit": lambda q: hashcat_exit_meaning(q["code"]),
    "mask": _mask,
    "extend": _extend,
    "ocap": lambda q: rerun_prefill.optimized_cap_warning(
        q["mode"], q["mask"], q["on"], q["type"]),
    "inputs": lambda q: rerun_prefill.check_attack_inputs(
        q["mode"], rerun_prefill.AvailableResources(q["w1"], q["w2"], q["mask"]), q["rules"]),
    "fill": _fill,
    "scale": _scale,
    "fan": _fan,
    "xorg": _xorg,
    "dir": _dir,
}

# ---- random questions ----

_OPTIONS = [f"--{o.long}" for o in hcargs._TABLE] + [f"-{o.short}" for o in hcargs._TABLE
                                                      if o.short]
_VALUES = ["1", "0", "4", "-1", "+3", "007", "99999999999", "1.5", "abc", "?l?d", "?1?a", "", " ",
           "=x", "a=b", "/etc/passwd", "../x", "$(id)", "a;b", "é", "٣", "0x10", "1,2", "1-3",
           "words.txt", "best.rule", "@wordlist:6f9619ff-8b86-d011-b42d-00cf4fc964ff", "@rule:zz",
           "@wordlist:6F9619FF8B86D011B42D00CF4FC964FF",
           "@rule:{6f9619ff-8b86-d011-b42d-00cf4fc964ff}",
           "\x00", "a\nb", "utf-8", "~/x", "%s"]
_JUNK = ["-", "--", "---", "-O=1", "--=x", "-w=3", "-w3", "-Ow3", "--opt", "-ZZ", "--STATUS",
         "hashcat"]


def _token() -> str:
    r = R.random()
    if r < 0.45:
        o = R.choice(_OPTIONS)
        return o + R.choice(["", "", f"={R.choice(_VALUES)}", R.choice(_VALUES)])
    if r < 0.85:
        return R.choice(_VALUES)
    if r < 0.95:
        return R.choice(_JUNK)
    return "".join(R.choice("-=ab?ld \"'\\1:@") for _ in range(R.randint(0, 6)))


def _tokens() -> list[str]:
    return [_token() for _ in range(R.randint(0, 5))]


def _full_tokens() -> list[str]:
    head = []
    if R.random() < 0.9:
        head += [R.choice(["-a", "--attack-mode"]), R.choice(["0", "1", "3", "6", "7", "9", "x"])]
    if R.random() < 0.6:
        head += R.choice([["-m", "1000"], ["--hash-type=0"], ["-m1000"], ["-m", "x"], ["-m"]])
    if R.random() < 0.3:
        head += ["-r", R.choice(_VALUES)]
    out = head + [R.choice(_VALUES[9:]) for _ in range(R.randint(0, 3))] + _tokens()[:2]
    if R.random() < 0.5:
        R.shuffle(out)
    return out


def _mask_text() -> str:
    units = ["?l", "?u", "?d", "?s", "?a", "?b", "?h", "?H", "?1", "?4", "??", "x", "?", "?z", "é"]
    if R.random() < 0.6:
        return R.choice(units) * R.randint(0, 30)
    return "".join(R.choice(units) for _ in range(R.randint(0, 12)))


def _cards() -> list[int]:
    return [R.choice([0, 0, 1, 26, 2**40]) for _ in range(4)]


def _error_text() -> str:
    from flamejob_core.diagnose import RULES

    parts = []
    for _ in range(R.randint(0, 3)):
        needle = R.choice(R.choice(RULES).needles)
        parts.append(R.choice([needle, needle.upper(), needle.title(), f"x {needle} y"]))
    parts += R.sample(["password=hunter2", "postgres://u:pw@h/db", "token abc", "é" * 5,
                       "Bearer eyJhbGciOi", "a" * 5000, "\x1b[31mred", "5f4dcc3b5aa765d61d8327deb"],
                      R.randint(0, 2))
    R.shuffle(parts)
    return R.choice(["\n", " ", ": "]).join(parts)


def _fill_question() -> Json:
    agents = list(range(1, R.randint(2, 6)))
    next_id = iter(range(100, 10_000))
    jobs = []
    for n in range(R.randint(1, 4)):
        keyspace = R.choice([0, 1, 500, 10_000, 1_000_000])
        rows, at = [], 0
        while at < keyspace and len(rows) < 6 and R.random() < 0.8:
            size = R.randint(1, max(keyspace // 3, 1))
            size = min(size, keyspace - at)
            state = R.choice(["done", "running", "pending", "failed", "running"])
            progress = 1.0 if state == "done" else round(R.random(), 3)
            rows.append([next(next_id), at, size, progress, state, False, None])
            at += size
        running = [r for r in rows if r[4] == "running" and r[2] > 4]
        if running and R.random() < 0.3:
            p = R.choice(running)
            half = p[2] // 2
            rows.append([next(next_id), p[1] + half, p[2] - half, 0.1, "running", True, p[0]])
        jobs.append({
            "id": n + 1, "group": R.choice(["", "g1", "g2"]), "priority": R.choice([1, 100, 100]),
            "created": R.randint(0, 3), "single": R.random() < 0.2,
            "allowed": None if R.random() < 0.6 else R.sample(agents, R.randint(0, len(agents))),
            "rate": R.choice([None, 0, 1, 50, 5000]), "rows": rows, "keyspace": keyspace,
            "seed": sum(r[4] == "running" for r in rows), "reslice": R.random() < 0.7,
        })
    quotas = [[g, float(R.choice([1, 100, 250])), R.choice([0, 0, 2]), R.choice([None, 0, 1, 5])]
              for g in ("g1", "g2") if R.random() < 0.5]
    free = [[a, R.randint(0, 3)] for a in agents]
    return {"jobs": jobs, "free": free, "quotas": quotas, "target": R.choice([1, 20, 900]),
            "min": R.choice([1, 100, 1024]), "max": R.choice([1024, 10**9]),
            "capacity": R.randint(0, 12)}


def _pci() -> str:
    domain = R.choice(["", "0000:", "00000000:"])
    return f"{domain}{R.randint(0, 255):02X}:{R.randint(0, 31):02x}.0"


QUESTIONS: dict[str, Callable[[], Json]] = {
    "tokenize": lambda: {"raw": R.choice([" ", "  ", "\t", "\n", ""]).join(
        R.choice([t, f'"{t}"', f"'{t}'", t.replace(" ", "\\ "), t + '"', t + "\\"])
        for t in _tokens())},
    "validate": lambda: {"tokens": _tokens(), "mode": R.choice([0, 1, 3, 6, 7])},
    "parse_full": lambda: {"tokens": _full_tokens()},
    "diagnose": lambda: {"text": _error_text()},
    "exit": lambda: {"code": R.randint(-20, 260)},
    "mask": lambda: {"mask": _mask_text(), "cards": _cards()},
    "extend": lambda: {"mask": _mask_text(), "cards": _cards(), "len": R.randint(0, 60),
                       "increment": R.random() < 0.5},
    "ocap": lambda: {"mode": R.choice([0, 1, 3, 6, 7]), "on": R.random() < 0.8,
                     "mask": R.choice([None, _mask_text()]),
                     "type": R.choice([None, 0, 1000, 3000, 1500, 14000])},
    "inputs": lambda: {"mode": R.randint(-1, 9), "w1": R.random() < 0.5, "w2": R.random() < 0.5,
                       "mask": R.random() < 0.5, "rules": R.random() < 0.3},
    "fill": _fill_question,
    "scale": lambda: {"d": [R.randint(-2, 9) for _ in range(5)], "extra": R.randint(-2, 9),
                      "b": [R.randint(0, 9), *(R.randint(-2, 9) for _ in range(3))],
                      "sensitive": R.random() < 0.2,
                      "spend": R.choice([0.0, -1.0, 0.3, 7.5, 1e300]),
                      "price": R.choice([0.0, -1.0, 0.7, 2.0, 1e-300]),
                      "life": R.choice([0, 1, 300, 3600])},
    "fan": lambda: {"p": [t := R.randint(50, 80), R.randint(0, 50), R.randint(50, 100),
                          t + R.randint(-2, 30), R.randint(0, 4), R.randint(1, 10),
                          R.choice([None, 90])], "start": R.randint(0, 100),
                    "rated": R.choice([0, 60, 91, 105]),
                    "temps": [[R.randint(40, 100) if R.random() < 0.95 else R.choice([-1, 0, 200]),
                               R.choice([None, R.randint(60, 110)])] for _ in range(12)]},
    "xorg": lambda: {"listing": "\n".join(
        f"{n}, {R.choice([_pci(), _pci(), 'bad', '01:00'])}" for n in range(R.randint(0, 4)))},
    "dir": lambda: {"sid": [1, (k := R.randint(0, 5)), 0, 0, 0, 0, 0, 5] + [
        R.randint(0, 255) for _ in range(4 * k + R.choice([0, 0, 0, 1]))],
        "text": "".join(R.choice(["*", "(", ")", "\\", "\0", "a", "data 52e", "data 775,", "Data "])
                        for _ in range(R.randint(0, 5))), "rc": R.choice([49, 49, 32])},
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("upstream", type=Path, help="flamejob (Rust) checkout at the release tag")
    ap.add_argument("--cases", type=int, default=5000, help="per function")
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    link = HERE / "upstream"
    if link.is_symlink():
        link.unlink()
    link.symlink_to(a.upstream.resolve())
    target = os.environ.get("CARGO_TARGET_DIR", str(HERE / "target"))
    subprocess.run(["cargo", "build", "--quiet", "--release"], cwd=HERE, check=True)

    R.seed(a.seed)
    questions = [{"f": f, **make()} for f, make in QUESTIONS.items() for _ in range(a.cases)]
    rust = subprocess.run(
        [f"{target}/release/conformance"],
        input="\n".join(json.dumps(q) for q in questions), text=True,
        capture_output=True, check=True,
    ).stdout.splitlines()
    differ: Counter[str] = Counter()
    for q, line in zip(questions, rust, strict=True):
        want = json.loads(line)
        got = json.loads(json.dumps(PYTHON[q["f"]](q)))
        if got != want:
            differ[q["f"]] += 1
            if differ[q["f"]] <= 3:
                print(f"DIFF {json.dumps(q)}")
                print(f"  rust   {json.dumps(want)}\n  python {json.dumps(got)}")
    for f in QUESTIONS:
        print(f"{f:<12} {a.cases - differ[f]:>6}/{a.cases} agree")
    return 1 if differ else 0


if __name__ == "__main__":
    raise SystemExit(main())
