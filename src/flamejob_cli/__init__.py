"""``fj``: the command-line client. Port of the ``flamejob-cli`` crate."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from collections.abc import Callable, Sequence
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from uuid import UUID

import httpx
from pydantic import BaseModel

from flamejob_api.schemas import HashlistCreate, JobConfig, JobCreate
from flamejob_client import ApiError, Client, load_token, save_token, token_path
from flamejob_core import Role

_Handler = Callable[[Client, argparse.Namespace], None]


def _version() -> str:
    try:
        return version("flamejob")
    except PackageNotFoundError:
        return "0.0.0"


def _show(a: argparse.Namespace, data: BaseModel | Sequence[BaseModel], text: str) -> None:
    """``text``, or the raw API objects with ``--json``."""
    if a.json:
        out = (
            data.model_dump(mode="json")
            if isinstance(data, BaseModel)
            else [d.model_dump(mode="json") for d in data]
        )
        print(json.dumps(out, indent=2, ensure_ascii=False))
    elif text:
        print(text)


def _roles(roles: list[Role]) -> str:
    return "[" + ", ".join(r.value.capitalize() for r in roles) + "]"


def _file_arg(c: Client, a: argparse.Namespace, value: str, kind: str) -> UUID:
    """A file id, or a local path to upload."""
    try:
        return UUID(value)
    except ValueError:
        pass
    if not Path(value).is_file():
        raise SystemExit(
            f"fj: --{kind} '{value}' is neither a known file id (UUID) nor a path to a local file"
        )
    f = c.upload_file(Path(value), kind)
    print(f"uploaded {kind} {f.id} ({f.name})", file=sys.stderr if a.json else sys.stdout)
    return f.id


# ---- commands ----


def _login(c: Client, a: argparse.Namespace) -> None:
    # Asking keeps the password out of the shell history and the process list.
    password = a.password if a.password is not None else getpass.getpass()
    r = c.login(a.user, password)
    save_token(r.token)
    print(f"logged in; roles: {_roles(r.roles)}")


def _whoami(c: Client, a: argparse.Namespace) -> None:
    me = c.me()
    _show(a, me, f"{me.username} {_roles(me.roles)}")


def _logout(c: Client, a: argparse.Namespace) -> None:
    token_path().unlink(missing_ok=True)
    print("logged out")


def _job_ls(c: Client, a: argparse.Namespace) -> None:
    jobs = c.list_jobs()
    _show(a, jobs, "\n".join(
        f"{j.id}  {j.name:<24}  {j.state.value.capitalize()}  p{j.priority}" for j in jobs
    ))


def _job_show(c: Client, a: argparse.Namespace) -> None:
    a.json = True
    _show(a, c.get_job(a.id), "")


def _job_submit(c: Client, a: argparse.Namespace) -> None:
    wordlist = _file_arg(c, a, a.wordlist, "wordlist") if a.wordlist else None
    job = c.create_job(
        JobCreate(
            name=a.name,
            hashlist_id=a.hashlist,
            attack_mode=a.attack_mode,
            priority=a.priority,
            config=JobConfig(
                wordlist_file_id=wordlist,
                rule_file_ids=[_file_arg(c, a, r, "rule") for r in a.rules],
                mask=a.mask,
            ),
        )
    )
    _show(a, job, f"submitted {job.id}")


def _job_action(c: Client, a: argparse.Namespace) -> None:
    c.job_action(a.id, a.action)


def _job_prio(c: Client, a: argparse.Namespace) -> None:
    c.set_priority(a.id, a.priority)


def _job_watch(c: Client, a: argparse.Namespace) -> None:
    print(f"watching {a.id} (Ctrl-C to stop)", flush=True)
    for event in c.events():
        if event.get("job_id", str(a.id)) == str(a.id):
            print(json.dumps(event), flush=True)


def _hashlist_ls(c: Client, a: argparse.Namespace) -> None:
    lists = c.list_hashlists()
    _show(a, lists, "\n".join(
        f"{h.id}  {h.name:<24}  -m {h.hash_type}  {h.cracked}/{h.total}" for h in lists
    ))


def _hashlist_create(c: Client, a: argparse.Namespace) -> None:
    h = c.create_hashlist(HashlistCreate(name=a.name, hash_type=a.hash_type))
    _show(a, h, f"created {h.id}")


def _hashlist_import(c: Client, a: argparse.Namespace) -> None:
    h = c.import_hashes(a.id, a.file)
    _show(a, h, f"{h.id} now has {h.total} hashes")


def _hashlist_cracked(c: Client, a: argparse.Namespace) -> None:
    found = c.list_cracked(a.id)
    _show(a, found, "\n".join(f"{x.hash}  ->  {x.plain}" for x in found))


def _file_add(c: Client, a: argparse.Namespace) -> None:
    f = c.upload_file(a.path, a.kind)
    _show(a, f, f"uploaded {f.id} ({f.name})")


def _file_ls(c: Client, a: argparse.Namespace) -> None:
    files = c.list_files()
    _show(a, files, "\n".join(
        f"{f.id}  {f.name:<24}  {f.kind}  {f.size_bytes} bytes" for f in files
    ))


def _file_rm(c: Client, a: argparse.Namespace) -> None:
    c.delete_file(a.id)
    print(f"deleted {a.id}")


# ---- parser ----


def build_parser() -> argparse.ArgumentParser:
    # --server and --json work before or after the subcommand. Below the top level they
    # have no default, so they can't undo a value given earlier.
    def options(suppress: bool) -> argparse.ArgumentParser:
        g = argparse.ArgumentParser(add_help=False)
        server = os.environ.get("FJ_SERVER") or "http://localhost:8443"
        g.add_argument("--server", default=argparse.SUPPRESS if suppress else server,
                       help="API base URL [FJ_SERVER]")
        g.add_argument("--json", action="store_true",
                       default=argparse.SUPPRESS if suppress else False, help="emit raw JSON")
        return g

    common = options(True)
    top = argparse.ArgumentParser(prog="fj", description="flamejob CLI", parents=[options(False)])
    top.add_argument("--version", "-V", action="version", version=f"fj {_version()}")
    groups = top.add_subparsers(required=True, metavar="COMMAND")

    def command(
        parent: argparse._SubParsersAction[argparse.ArgumentParser], name: str, run: _Handler,
        help_: str, with_id: bool = False,
    ) -> argparse.ArgumentParser:
        p = parent.add_parser(name, help=help_, description=help_, parents=[common])
        if with_id:
            p.add_argument("id", type=UUID)
        p.set_defaults(run=run)
        return p

    def group(name: str, help_: str) -> argparse._SubParsersAction[argparse.ArgumentParser]:
        p = groups.add_parser(name, help=help_, description=help_, parents=[common])
        return p.add_subparsers(required=True, metavar="COMMAND")

    p = command(groups, "login", _login, "sign in and remember the session")
    p.add_argument("--user", required=True)
    p.add_argument("--password", help="omit to be asked")
    command(groups, "whoami", _whoami, "show the signed-in user")
    command(groups, "logout", _logout, "forget the session")

    job = group("job", "submit and control jobs")
    command(job, "ls", _job_ls, "list jobs in queue order")
    command(job, "show", _job_show, "show one job", with_id=True)
    p = command(job, "submit", _job_submit, "submit a job")
    p.add_argument("--hashlist", type=UUID, required=True)
    p.add_argument("-a", "--attack-mode", type=int, default=0)
    p.add_argument("--name", required=True)
    p.add_argument("--wordlist", help="file id, or a local path to upload")
    p.add_argument("--mask")
    p.add_argument("--rule", dest="rules", action="append", default=[],
                   help="file id, or a local path to upload (repeatable)")
    p.add_argument("--priority", type=int, default=100)
    for action in ("pause", "resume", "cancel"):
        p = command(job, action, _job_action, f"{action} a job", with_id=True)
        p.set_defaults(action=action)
    command(job, "prio", _job_prio, "set a job's priority", with_id=True).add_argument(
        "priority", type=int
    )
    command(job, "watch", _job_watch, "follow a job's events", with_id=True)

    hashlist = group("hashlist", "manage hashlists")
    command(hashlist, "ls", _hashlist_ls, "list hashlists")
    p = command(hashlist, "create", _hashlist_create, "create an empty hashlist")
    p.add_argument("--name", required=True)
    p.add_argument("-m", "--hash-type", type=int, required=True)
    command(hashlist, "cracked", _hashlist_cracked, "show cracked hashes", with_id=True)
    command(hashlist, "import", _hashlist_import, "add hashes from a file", with_id=True
            ).add_argument("file", type=Path)

    file = group("file", "manage wordlists, rules and masks")
    p = command(file, "add", _file_add, "upload a file")
    p.add_argument("path", type=Path)
    p.add_argument("--kind", default="other", help="wordlist, rule, mask or other")
    command(file, "ls", _file_ls, "list files")
    command(file, "rm", _file_rm, "delete a file", with_id=True)
    return top


def main(argv: Sequence[str] | None = None) -> None:
    a = build_parser().parse_args(argv)
    try:
        with Client(a.server, token=load_token()) as client:
            a.run(client, a)
    except ApiError as exc:
        hint = "; try `fj login`" if exc.status == 401 and a.run is not _login else ""
        raise SystemExit(f"fj: {exc}{hint}") from exc
    except httpx.HTTPError as exc:
        raise SystemExit(f"fj: {a.server}: {exc}") from exc
    except OSError as exc:
        raise SystemExit(f"fj: {exc}") from exc
    except KeyboardInterrupt:
        raise SystemExit(130) from None
