"""The v2.7.3 HTTP surface, over a real server."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from flamejob_server.config import CloudCfg, CloudPoolCfg
from flamejob_server.pki import Pki
from live import Live, MockAgent, enroll

pytestmark = pytest.mark.postgres

# Every route of the Rust v2.7.3 router.
RUST_ROUTES = """
GET /metrics|GET /healthz|GET /devices|GET /devices/{}/history|GET /agents|DELETE /agents/{}
POST /agent/enroll|GET /agent/files/{}|POST /admin/agent-claims|GET /admin/site-settings
PUT /admin/site-settings|GET /admin/directory/config|PUT /admin/directory/config
POST /admin/directory/test|POST /admin/directory/test-login|POST /admin/directory/enable
POST /admin/directory/disable|GET /admin/directory/role-map|POST /admin/directory/role-map
DELETE /admin/directory/role-map|GET /admin/directory/grants|POST /admin/directory/grants
DELETE /admin/directory/grants|GET /admin/directory/quotas|PUT /admin/directory/quotas
DELETE /admin/directory/quotas|GET /admin/pools|POST /admin/pools|DELETE /admin/pools/{}
POST /admin/pools/{}/members|DELETE /admin/pools/{}/members/{}|POST /auth/login|GET /auth/me
GET /auth/api-keys|POST /auth/api-keys|DELETE /auth/api-keys/{}|GET /jobs|POST /jobs
POST /jobs/args/validate|POST /jobs/clear|GET /jobs/history|GET /jobs/{}|PATCH /jobs/{}
POST /jobs/{}/rerun|GET /jobs/{}/lineage|GET /jobs/{}/diagnosis|GET /jobs/{}/tasks
POST /jobs/{}/pause|POST /jobs/{}/resume|POST /jobs/{}/cancel|POST /jobs/{}/pin
DELETE /jobs/{}/pin|POST /jobs/{}/priority|POST /jobs/{}/preempt|POST /jobs/{}/scale
GET /hashlists|POST /hashlists|GET /hashlists/{}/cracked|PUT /hashlists/{}/sensitive
POST /hashlists/{}/hashes|GET /files|POST /files|GET /files/usage|GET /cloud/status
DELETE /files/{}|GET /events|POST /admin/users
"""


async def test_every_rust_route_exists(pg_dsn: str, tmp_path: Path) -> None:
    import re

    async with Live(pg_dsn, tmp_path) as s:
        doc = await s.ok("GET", "/openapi.json")
        have = {
            f"{m.upper()} {re.sub(r'{[^}]*}', '{}', path)}"
            for path, ops in doc["paths"].items()
            for m in ops
        }
        want = {r.strip() for r in RUST_ROUTES.replace("\n", "|").split("|") if r.strip()}
        assert want - have == set()
        assert doc["info"]["title"] == "flamejob"


async def test_docs_page_needs_no_internet(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path) as s:
        html = (await s.http.get("/docs")).text
        assert "./docs/rapidoc.js" in html
        assert "//unpkg" not in html and 'src="http' not in html
        js = await s.http.get("/docs/rapidoc.js")
        assert js.headers["content-type"].startswith("text/javascript") and len(js.text) > 100_000


async def test_login_directory_off_and_throttle(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path) as s:
        bad = {"username": "superadmin", "password": "nope"}
        codes = [(await s.http.post("/auth/login", json=bad)).status_code for _ in range(11)]
        assert codes == [401] * 10 + [429]
        # Another account from the same address is unaffected.
        other = {"username": "someone", "password": "nope"}
        assert (await s.http.post("/auth/login", json=other)).status_code == 401


async def test_arguments_are_checked_on_submit(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path) as s:
        h = await s.hashlist()

        async def submit(mode: int = 3, **cfg: object) -> tuple[int, str]:
            body = {"name": "j", "hashlist_id": h, "attack_mode": mode, "config": cfg}
            r = await s.http.post("/jobs", json=body)
            return r.status_code, r.json().get("detail", "")

        assert (await submit(mask="?d", extra_args=["-O", "--status-timer=1"]))[0] == 400
        assert (await submit(mask="?d", extra_args=["--outfile=/etc/passwd"]))[0] == 400
        assert (await submit(mask="?d", extra_args=["-O"]))[0] == 201
        assert (await submit(mask="--version"))[0] == 400
        assert (await submit(mode=0, mask="?d"))[0] == 400
        # A whole typed command, with its files looked up by name.
        code, detail = await submit(
            arg_mode="full_custom", custom_raw="-m 0 -a 0 words.txt -r best.rule"
        )
        assert code == 400 and "no ingested wordlist named `words.txt`" in detail
        words = await s.file("words.txt", b"a\nb\n")
        rule = await s.file("best.rule", b":\n", kind="rule")
        body = {
            "name": "j", "hashlist_id": h, "attack_mode": 3,
            "config": {
                "arg_mode": "full_custom",
                "custom_raw": "-m 0 -a 0 words.txt -r best.rule -O",
            },
        }
        job = (await s.ok("POST", "/jobs", json=body))["id"]
        row = await s.pg.fetchrow("SELECT attack_mode, config FROM jobs WHERE id = $1", job)
        cfg = json.loads(row["config"])
        assert row["attack_mode"] == 0
        assert (cfg["wordlist_file_id"], cfg["rule_file_ids"]) == (words, [rule])
        code, detail = await submit(
            arg_mode="full_custom", custom_raw="-m 1000 -a 3 ?d?d"
        )
        assert code == 400 and "hash type" in detail

        v = await s.ok(
            "POST", "/jobs/args/validate",
            json={"raw": "-m 0 -a 0 nope.txt", "attack_mode": 0, "mode": "full_custom"},
        )
        assert not v["ok"] and v["derived"]["wordlist"]["status"] == "not_found"


async def test_burst_policy_cannot_be_set_on_submit(pg_dsn: str, tmp_path: Path) -> None:
    """Rust v2.7.3 stores it as sent, sidestepping the ManageCloud and sensitivity
    checks that POST /jobs/{id}/scale makes."""
    async with Live(pg_dsn, tmp_path) as s:
        burst = {
            "pool_id": "00000000-0000-0000-0000-000000000001",
            "max_instances": 99, "max_spend": 1e6,
        }
        job = await s.job(burst=burst)
        cfg = json.loads(await s.pg.fetchval("SELECT config FROM jobs WHERE id = $1", job))
        assert cfg["burst"] is None


async def test_rerun_extend_and_lineage(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path) as s:
        root = await s.job("?d?d")
        r = await s.http.post(f"/jobs/{root}/rerun", json={"extend_to_len": 4, "preview": True})
        assert r.status_code == 200
        assert r.json()["job"] is None and r.json()["effective_mask"] == "?d?d?d?d"
        assert r.json()["new_keyspace_preview"] == "10000"
        r = await s.http.post(f"/jobs/{root}/rerun", json={"extend_to_len": 4})
        assert r.status_code == 201
        child = r.json()["job"]
        assert child["parent_job_id"] == root and child["name"] == "j (re-run)"
        words = await s.file("w", b"x\n")
        # Changing the attack sheds the inputs the new one can't use.
        r = await s.ok(
            "POST", f"/jobs/{child['id']}/rerun",
            json={"attack_mode": 0, "wordlist_file_id": words, "name": "dict"},
        )
        assert r["effective_mask"] is None
        lin = await s.ok("GET", f"/jobs/{r['job']['id']}/lineage")
        assert [e["id"] for e in lin["ancestry"]] == [r["job"]["id"], child["id"], root]
        assert lin["ancestry"][1]["lineage_kind"] == "extend"
        lin = await s.ok("GET", f"/jobs/{root}/lineage")
        assert [e["id"] for e in lin["children"]] == [child["id"]]
        for body in ({"extend_to_len": 2}, {"attack_mode": 0}, {"wordlist_file_id": root}):
            assert (await s.http.post(f"/jobs/{root}/rerun", json=body)).status_code == 400


async def test_history_lists_live_and_archived(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path) as s, MockAgent(s):
        one = await s.job()
        await s.wait(one, "exhausted")
        assert [(h["id"], h["archived"]) for h in await s.ok("GET", "/jobs/history")] == [
            (one, False)
        ]
        assert (await s.ok("POST", "/jobs/clear"))["cleared"] == 1
        two = await s.job()
        await s.wait(two, "exhausted")
        assert [(h["id"], h["archived"]) for h in await s.ok("GET", "/jobs/history")] == [
            (two, False), (one, True)
        ]


async def test_sensitive_flag_and_scale(pg_dsn: str, tmp_path: Path) -> None:
    cloud = CloudCfg(pools=[CloudPoolCfg(name="c", provider="runpod", agent_pool="rented")])
    async with (
        Live(pg_dsn, tmp_path, cloud=cloud) as s,
        MockAgent(s, keyspace=1_000_000, rate=1000),
    ):
        h = await s.hashlist()
        job = await s.job(hashlist=h)
        await s.wait(job, "running")
        pools = {
            n: (await s.ok("POST", "/admin/pools", json={"name": n}))["id"]
            for n in ("rented", "local")
        }

        async def burst(pool: str, spend: float = 5) -> int:
            b = {"pool_id": pools[pool], "max_instances": 2, "max_spend": spend}
            r = await s.http.post(f"/jobs/{job}/scale", json={"burst": b})
            return r.status_code

        assert await burst("local") == 400  # not cloud-backed
        assert await burst("rented", -1) == 400
        await s.ok("PUT", f"/hashlists/{h}/sensitive", json={"sensitive": True})
        assert await burst("rented") == 403
        await s.ok("PUT", f"/hashlists/{h}/sensitive", json={"sensitive": False})
        assert await burst("rented") == 202
        cfg = json.loads(await s.pg.fetchval("SELECT config FROM jobs WHERE id = $1", job))
        assert cfg["burst"]["max_instances"] == 2 and cfg["mask"] == "?d?d?d?d"
        admin = await s.as_user("adm", "admin")
        r = await admin.post(f"/jobs/{job}/scale", json={"add_local": True})
        assert r.status_code == 202 and r.json()["widened_local"] is True
        await admin.aclose()
        audited = await s.pg.fetch(
            "SELECT detail FROM audit_events WHERE action = 'hashlist.sensitive' ORDER BY id"
        )
        assert [json.loads(r["detail"]) for r in audited] == [
            {"old": False, "new": True}, {"old": True, "new": False}
        ]
        assert (await s.ok("GET", "/cloud/status"))["enabled"] is False


async def test_agent_lifecycle(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path) as s:
        agent = MockAgent(s, "box", slots=1)
        async with agent:
            while (await s.ok("GET", "/agents"))[0]["status"] != "online":
                await asyncio.sleep(0.01)
            assert (await s.http.delete(f"/agents/{agent.id}")).status_code == 409
            sample = {
                "name": "GPU0", "kind": "gpu", "temp": 60, "util": 99, "mem_used": 1,
                "mem_total": 2, "pstate": "P2", "power_w": 200, "fan": 50, "clock_mhz": 1500,
                "mem_clock_mhz": 7000, "hashrate": 5,
            }
            await agent.send(type="metrics", samples=[sample])
            while not (devices := await s.ok("GET", "/devices")):
                await asyncio.sleep(0.01)
            assert devices[0]["name"] == "box/GPU0"
            text = (await s.http.get("/metrics")).text
            assert 'flamejob_device_temp_celsius{device="box/GPU0"} 60.0' in text
        while (await s.ok("GET", "/agents"))[0]["status"] != "away":
            await asyncio.sleep(0.01)
        assert (await s.http.delete(f"/agents/{agent.id}")).status_code == 204
        assert await s.ok("GET", "/devices") == []  # its devices went with it


async def test_reconnect_before_the_old_socket_dies(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path) as s, MockAgent(s, "box") as a:
        old, old_loop = a.ws, a.loop
        await a.connect()
        await asyncio.sleep(0.1)
        old_loop.cancel()
        await old.close()
        await asyncio.sleep(0.1)
        assert (await s.ok("GET", "/agents"))[0]["status"] == "online"
        await s.wait(await s.job(), "exhausted")


async def test_files_roundtrip_to_an_agent(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path) as s:
        content = b"word\r\n--boundary\r\n\xff\x00" * 50_000
        # `kind` may come before or after the file.
        file_id = await s.file("wörds & more.txt", content)
        listed = (await s.ok("GET", "/files"))[0]
        assert listed["name"] == "wörds & more.txt" and listed["size_bytes"] == len(content)
        _, cert = await enroll(s, "a")
        auth = {"x-agent-cert": cert.encode().hex()}
        r = await s.http.get(f"/agent/files/{file_id}", headers=auth)
        assert r.content == content
        assert (await s.http.get(f"/agent/files/{file_id}")).status_code == 401
        r = await s.http.post("/files", data={"kind": "rule"}, files={"other": ("x", b"y")})
        assert r.status_code == 400
        assert len(list((tmp_path / "files").iterdir())) == 1  # nothing left behind


async def test_site_https_settings(pg_dsn: str, tmp_path: Path) -> None:
    from test_listeners import self_signed

    async with Live(pg_dsn, tmp_path) as s:
        put = "/admin/site-settings"
        assert (await s.http.put(put, json={"https_enabled": True})).status_code == 400
        cert, key = self_signed()
        _, other_key = self_signed()
        bad = {"https_enabled": True, "tls_cert_pem": cert, "tls_key_pem": other_key}
        assert (await s.http.put(put, json=bad)).status_code == 400
        good = {"https_enabled": True, "tls_cert_pem": cert, "tls_key_pem": key}
        view = await s.ok("PUT", put, json=good)
        assert view["has_key"] and view["cert_fingerprint"]
        assert key.strip() not in json.dumps(view)
        # Omitted fields keep the stored pair.
        view = await s.ok("PUT", put, json={"https_enabled": False})
        assert view["has_cert"] and view["has_key"] and not view["https_enabled"]


async def test_event_stream(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path) as s, s.http.stream("GET", "/events") as r:
        assert r.headers["content-type"].startswith("text/event-stream")
        lines = r.aiter_lines()
        await lines.__anext__()
        job = await s.job()
        async for line in lines:
            if line.startswith("data:"):
                assert json.loads(line[5:]) == {
                    "type": "JobUpdated", "job_id": job, "state": "queued"
                }
                break


async def test_directory_admin(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path) as s:
        d = "/admin/directory"
        cfg = await s.ok("GET", f"{d}/config")
        update = {k: v for k, v in cfg.items() if k not in ("has_bind_password", "has_ca_bundle")}
        update |= {
            "servers": ["127.0.0.1:1"], "base_dn": "dc=x", "bind_dn": "cn=svc",
            "transport": "ldaps", "bind_password": "s3cret",
        }
        view = await s.ok("PUT", f"{d}/config", json=update)
        assert view["has_bind_password"] and "s3cret" not in json.dumps(view)
        # Saving again without the password keeps it.
        view = await s.ok("PUT", f"{d}/config", json={**update, "bind_password": None})
        assert view["has_bind_password"]
        assert (await s.http.post(f"{d}/enable")).status_code == 400  # not tested yet
        t = await s.ok("POST", f"{d}/test", json={})
        assert [x["name"] for x in t["steps"]] == ["discovery", "connect+tls"] and not t["ok"]
        view = await s.ok("POST", f"{d}/enable?force=true")
        assert view["enabled"]
        r = await s.http.post("/auth/login", json={"username": "ann", "password": "x"})
        assert (r.status_code, r.json()["detail"]) == (401, "directory unreachable")
        assert not (await s.ok("POST", f"{d}/disable"))["enabled"]

        entry = {"group_sid": " S-1-5-32-1 ", "role": "operator", "group_cn": "ops"}
        await s.ok("POST", f"{d}/role-map", json=entry)
        assert (await s.ok("GET", f"{d}/role-map"))[0]["group_sid"] == "S-1-5-32-1"
        await s.ok("DELETE", f"{d}/role-map", json=entry)
        assert await s.ok("GET", f"{d}/role-map") == []
        pool = await s.ok("POST", "/admin/pools", json={"name": "p"})
        assert (await s.http.post("/admin/pools", json={"name": "p"})).status_code == 400
        grant = {"group_sid": "S-1", "pool_id": pool["id"]}
        await s.ok("POST", f"{d}/grants", json=grant)
        assert (await s.ok("GET", f"{d}/grants"))[0]["pool_name"] == "p"
        quota = {"group_sid": "S-1", "weight": 2, "floor_slots": 0, "max_submit_jobs": 3}
        await s.ok("PUT", f"{d}/quotas", json=quota)
        assert (await s.ok("GET", f"{d}/quotas"))[0]["weight"] == 2
        assert (await s.http.put(f"{d}/quotas", json={**quota, "weight": 0})).status_code == 400


def test_pki_is_shared_with_rust_layout(tmp_path: Path) -> None:
    assert Pki.load_or_create(tmp_path).ca_pem == Pki.load_or_create(tmp_path).ca_pem
