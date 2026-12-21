//! One JSON request per input line, one JSON answer per output line.
#![allow(dead_code, unused_imports)]

#[path = "../upstream/crates/flamejob-server/src/fairness.rs"]
mod fairness;
#[path = "../upstream/crates/flamejob-server/src/fill_plan.rs"]
mod fill_plan;
#[path = "../upstream/crates/flamejob-agent/src/gpu.rs"]
mod gpu;
#[path = "../upstream/crates/flamejob-server/src/hcargs.rs"]
mod hcargs;
#[path = "../upstream/crates/flamejob-server/src/cloud/plan.rs"]
mod plan;
#[path = "../upstream/crates/flamejob-server/src/rerun_prefill.rs"]
mod rerun_prefill;
#[path = "../upstream/crates/flamejob-server/src/reservoir.rs"]
mod reservoir;
#[path = "../upstream/crates/flamejob-server/src/directory/util.rs"]
mod dirutil;
#[path = "../upstream/crates/flamejob-agent/src/xorg.rs"]
mod xorg;

use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, Write};
use uuid::Uuid;

fn s(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_string()
}
fn strs(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().map(s).collect()).unwrap_or_default()
}
fn opt(v: &Value) -> Option<String> {
    v.as_str().map(String::from)
}
fn i(v: &Value) -> i64 {
    v.as_i64().unwrap_or(0)
}
fn u(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}
fn id(v: &Value) -> Uuid {
    Uuid::from_u128(u(v) as u128)
}
fn n(x: Uuid) -> u64 {
    x.as_u128() as u64
}
fn diags(e: &[hcargs::Diagnostic]) -> Value {
    json!(e.iter().map(|d| json!([d.index, d.token, d.reason])).collect::<Vec<_>>())
}
fn rref(r: &Option<hcargs::ResourceRef>) -> Value {
    match r {
        Some(r) => json!([r.raw, r.explicit_id]),
        None => Value::Null,
    }
}
fn cards(v: &Value) -> [u64; 4] {
    [u(&v[0]), u(&v[1]), u(&v[2]), u(&v[3])]
}

fn fill(q: &Value) -> Value {
    let mut jobs: Vec<fill_plan::JobSlot> = q["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|j| {
            let rows: Vec<fill_plan::TaskRow> = j["rows"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| fill_plan::TaskRow {
                    id: id(&r[0]),
                    offset: i(&r[1]),
                    len: i(&r[2]),
                    progress: r[3].as_f64().unwrap(),
                    state: s(&r[4]),
                    speculative: r[5].as_bool().unwrap(),
                    parent_task_id: r[6].as_u64().map(|x| Uuid::from_u128(x as u128)),
                })
                .collect();
            fill_plan::JobSlot {
                job_id: id(&j["id"]),
                group: s(&j["group"]),
                priority: i(&j["priority"]) as i32,
                created_at: i(&j["created"]),
                fanout: if j["single"].as_bool().unwrap() {
                    flamejob_api::FanoutMode::Single
                } else {
                    flamejob_api::FanoutMode::Spread
                },
                allowed_agents: j["allowed"].as_array().map(|a| a.iter().map(id).collect()),
                rate: fill_plan::pick_rate(j["rate"].as_u64(), 1000),
                pending: rows
                    .iter()
                    .filter(|r| r.state == "pending" && r.len > 0)
                    .map(|r| {
                        let (a, b) = (r.offset as u64, (r.offset + r.len) as u64);
                        (r.id, reservoir::KeyRange::new(a, b))
                    })
                    .collect(),
                reservoir: fill_plan::reservoir_from_rows(&rows, i(&j["keyspace"])),
                in_flight_seed: i(&j["seed"]),
                reslice_ready: j["reslice"].as_bool().unwrap(),
            }
        })
        .collect();
    let free: HashMap<Uuid, u32> = q["free"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (id(&a[0]), u(&a[1]) as u32))
        .collect();
    let quotas = q["quotas"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| {
            let quota = fairness::Quota {
                weight: g[1].as_f64().unwrap(),
                floor: i(&g[2]),
                ceil: g[3].as_i64(),
            };
            (s(&g[0]), quota)
        })
        .collect();
    let sizing = fill_plan::Sizing {
        target_secs: u(&q["target"]),
        min_len: u(&q["min"]),
        max_len: u(&q["max"]),
    };
    let mut next = 1_000_000u128;
    let out = fill_plan::plan_fill_pass(
        &mut jobs, &free, &quotas, sizing, 0.9, u(&q["capacity"]) as usize,
        || {
            next += 1;
            Uuid::from_u128(next)
        },
    );
    json!(out
        .iter()
        .map(|a| json!([
            n(a.job_id), n(a.agent_id), n(a.chunk_id), a.range.start, a.range.end,
            a.speculative, a.parent.map(n), a.adopt
        ]))
        .collect::<Vec<_>>())
}

fn answer(q: &Value) -> Value {
    match q["f"].as_str().unwrap() {
        "tokenize" => json!(hcargs::tokenize(&s(&q["raw"]))),
        "validate" => {
            let ctx = hcargs::Ctx { attack_mode: i(&q["mode"]) as i16 };
            let r = hcargs::validate(&strs(&q["tokens"]), &ctx);
            json!([r.ok, r.normalized, diags(&r.errors), r.error_summary(),
                   hcargs::effective_preview(ctx.attack_mode, &r.normalized)])
        }
        "parse_full" => {
            let p = hcargs::parse_full(&strs(&q["tokens"]));
            json!([p.ok, p.attack_mode, p.hash_type, rref(&p.wordlist), rref(&p.wordlist2),
                   p.rules.iter().map(|r| rref(&Some(r.clone()))).collect::<Vec<_>>(),
                   p.mask, p.extra_args, diags(&p.errors), p.error_summary()])
        }
        "diagnose" => {
            let t = s(&q["text"]);
            let found = flamejob_core::diagnose(&t);
            json!([found.iter().map(|d| json!([d.code, d.title, d.cause, d.fixes])).collect::<Vec<_>>(),
                   flamejob_core::redact_error(&t)])
        }
        "exit" => json!(flamejob_core::hashcat_exit_meaning(i(&q["code"]) as i32)),
        "mask" => {
            let m = s(&q["mask"]);
            let k = rerun_prefill::mask_keyspace(&m, &cards(&q["cards"]));
            json!([rerun_prefill::mask_position_count(&m), k.map(|k| k.to_string())])
        }
        "extend" => {
            let style = if q["increment"].as_bool().unwrap() {
                rerun_prefill::ExtendStyle::IncrementFrom
            } else {
                rerun_prefill::ExtendStyle::LengthOnly
            };
            let len = u(&q["len"]) as usize;
            let c = cards(&q["cards"]);
            match rerun_prefill::plan_length_extension(&s(&q["mask"]), len, style, &c, "#x") {
                Err(e) => json!({ "err": e }),
                Ok(p) => {
                    let (mask, extra) = match p.plan {
                        rerun_prefill::AntiRedundancyPlan::LengthOnlyMask { mask, extra_args }
                        | rerun_prefill::AntiRedundancyPlan::IncrementFrom { mask, extra_args, .. }
                            => (mask, extra_args),
                    };
                    json!([mask, extra, p.new_keyspace.map(|k| k.to_string()), p.provenance])
                }
            }
        }
        "ocap" => json!(rerun_prefill::optimized_cap_warning(
            i(&q["mode"]) as i16, opt(&q["mask"]).as_deref(), q["on"].as_bool().unwrap(),
            q["type"].as_i64().map(|x| x as i32))),
        "inputs" => json!(rerun_prefill::check_attack_inputs(
            i(&q["mode"]) as i16,
            rerun_prefill::AvailableResources {
                has_wordlist1: q["w1"].as_bool().unwrap(),
                has_wordlist2: q["w2"].as_bool().unwrap(),
                has_mask: q["mask"].as_bool().unwrap(),
            },
            q["rules"].as_bool().unwrap()).err()),
        "fill" => fill(q),
        "scale" => {
            let d = plan::PoolDemand {
                pending: i(&q["d"][0]), free: i(&q["d"][1]), owned: i(&q["d"][2]),
                min: i(&q["d"][3]), max: i(&q["d"][4]),
            };
            let p = plan::plan_with_burst(&d, i(&q["extra"]));
            json!([p.launch, p.terminate,
                   plan::job_burst_instances(u(&q["b"][0]), i(&q["b"][1]), i(&q["b"][2]),
                                             i(&q["b"][3]), q["sensitive"].as_bool().unwrap()),
                   plan::spend_cap_instances(q["spend"].as_f64().unwrap(),
                                             q["price"].as_f64().unwrap(), u(&q["life"]))])
        }
        "fan" => {
            let p = gpu::FanPolicy {
                target_temp: i(&q["p"][0]) as i32, min_fan: i(&q["p"][1]) as i32,
                max_fan: i(&q["p"][2]) as i32, critical_temp: i(&q["p"][3]) as i32,
                deadband: i(&q["p"][4]) as i32, down_step: i(&q["p"][5]) as i32,
                mem_target: q["p"][6].as_i64().map(|x| x as i32),
            };
            let mut st = gpu::FanState::new(i(&q["start"]) as i32);
            let mut out = Vec::new();
            for t in q["temps"].as_array().unwrap() {
                let mem = t[1].as_i64().map(|x| x as i32);
                let (a, next) = gpu::decide_fan(&p, st, i(&t[0]) as i32, mem);
                st = next;
                out.push(match a {
                    gpu::FanAction::Set(f) => json!(["set", f]),
                    gpu::FanAction::Hold => json!(["hold", 0]),
                    gpu::FanAction::Critical(f) => json!(["critical", f]),
                });
            }
            json!([out, gpu::critical_for(i(&q["rated"]) as i32, p.target_temp, None)])
        }
        "xorg" => {
            let g = xorg::parse_gpu_pci(&s(&q["listing"]));
            json!([xorg::render_xorg_conf(&g, 28, "1024x768"),
                   xorg::render_xorg_service(3, "/c", "/a", "grp", "/x"),
                   xorg::render_agent_dropin(3, "/a", true, false),
                   xorg::render_fan_sudoers("usr", "/n")])
        }
        "dir" => {
            let raw: Vec<u8> =
                q["sid"].as_array().unwrap().iter().map(|b| u(b) as u8).collect();
            let text = s(&q["text"]);
            let sub = dirutil::extract_ad_sub_code(&text);
            json!([dirutil::format_sid(&raw), dirutil::escape_filter(&text),
                   dirutil::describe_bind_error(u(&q["rc"]) as u32, sub.as_deref()), sub])
        }
        other => panic!("unknown function {other}"),
    }
}

fn main() {
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let q: Value = serde_json::from_str(&line.unwrap()).unwrap();
        writeln!(out, "{}", answer(&q)).unwrap();
    }
}
