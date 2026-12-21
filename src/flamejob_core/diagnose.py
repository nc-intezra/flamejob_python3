"""Job error diagnosis: failure text -> likely causes and things to try.

Port of ``crates/flamejob-core/src/diagnose.rs`` (v2.7.3). Pure, so the server,
CLI and TUI can share it. ``RULES`` was generated from the Rust table; the
conformance test compares the two implementations.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Diagnosis:
    code: str
    title: str
    cause: str
    fixes: tuple[str, ...]


@dataclass(frozen=True)
class _Rule:
    code: str
    needles: tuple[str, ...]  # any of these lowercase substrings triggers the rule
    title: str
    cause: str
    fixes: tuple[str, ...]


RULES: tuple[_Rule, ...] = (
    _Rule(
        code="hash_format",
        needles=(
            "token length exception",
            "separator unmatched",
            "signature unmatched",
            "salt-length exception",
            "salt-value exception",
            "hash-encoding exception",
            "hash-value exception",
            "line-length exception",
            "no hashes loaded",
        ),
        title="The hashes don't match the chosen hash type",
        cause=(
            "hashcat could not parse some or all lines of the hashlist as the selected "
            "hash mode (-m). Either the mode is wrong, or the lines carry extra fields "
            "(usernames, domains, trailing spaces)."
        ),
        fixes=(
            (
                "Check the hash mode: run `hashcat --identify <file>` or compare a line "
                "against `hashcat --example-hashes -m <mode>`."
            ),
            (
                "If lines look like `user:hash`, strip the username or add `--username` to "
                "the job's custom arguments."
            ),
            (
                "Remove blank lines, Windows line endings and stray whitespace from the "
                "hashlist, then re-import it."
            ),
            (
                "If only some lines were rejected, the job may have run on the rest: check "
                "how many hashes the hashlist shows."
            ),
        ),
    ),
    _Rule(
        code="no_devices",
        needles=(
            "no devices found",
            "no devices left",
            "no opencl, metal, hip or cuda installation found",
            "no opencl or cuda installation found",
            "clgetplatformids",
            "cuinit",
            "cuda_error_no_device",
            "cl_platform_not_found",
            "nvml_error",
        ),
        title="hashcat found no usable GPU on the agent",
        cause=(
            "The agent's hashcat could not open a compute backend: the GPU driver or "
            "CUDA/OpenCL runtime is missing, broken, or not visible to the account the "
            "agent runs as."
        ),
        fixes=(
            (
                "On the agent, run `nvidia-smi` and `hashcat -I` as the agent's service "
                "user. Both should list the GPUs."
            ),
            (
                "Reinstall or update the NVIDIA driver and the CUDA/OpenCL runtime; reboot "
                "after a driver update."
            ),
            (
                "Make sure the service user is in the `video` (and on some systems `render`) "
                "group."
            ),
            (
                "If the agent runs in a container or VM, check that the GPUs are passed "
                "through."
            ),
        ),
    ),
    _Rule(
        code="out_of_memory",
        needles=(
            "out of memory",
            "out_of_memory",
            "cl_out_of_resources",
            "cl_mem_object_allocation_failure",
            "not enough allocatable device memory",
            "insufficient memory",
            "cannot allocate memory",
        ),
        title="The GPU or host ran out of memory",
        cause=(
            "The attack needs more GPU memory (or host RAM) than was free. Large rule "
            "files, big wordlists with -a 1/6/7, slow hash modes and other programs "
            "using the GPU all add to this."
        ),
        fixes=(
            (
                "Check `nvidia-smi` on the agent for other processes holding GPU memory, and "
                "stop them."
            ),
            "Lower the workload: add `-w 2` or `-w 1` to the job's custom arguments.",
            "Split the rule file or wordlist, or use a smaller one, and run again.",
            "Pin the job to an agent with more GPU memory.",
        ),
    ),
    _Rule(
        code="thermal",
        needles=(
            "temperature limit",
            "temperature abort",
            "gpu-watchdog",
            "watchdog alarm",
            "overheat protection",
        ),
        title="A GPU got too hot and the run was stopped",
        cause=(
            "hashcat's temperature watchdog or flamejob's agent overheat protection "
            "stopped the chunk to protect the card."
        ),
        fixes=(
            (
                "Check airflow and fans on the agent; `nvidia-smi -q -d TEMPERATURE` shows "
                "current and limit temperatures."
            ),
            (
                "If the agent uses flamejob fan control, check its `--fan-*` settings and "
                "that the fan helper is running."
            ),
            "Lower the workload (`-w 2`) so the cards run cooler.",
            (
                "Only if the cards are rated for it: raise hashcat's limit with "
                "`--hwmon-temp-abort=<C>` in custom arguments."
            ),
        ),
    ),
    _Rule(
        code="kernel_build",
        needles=(
            "clbuildprogram",
            "nvrtccompileprogram",
            "nvrtc_error",
            "kernel build",
            "build failed",
            "cuda_error_unsupported_ptx_version",
            "cumoduleloaddata",
        ),
        title="hashcat could not compile its GPU kernel",
        cause=(
            "The GPU driver, the CUDA toolkit and the hashcat version on the agent don't "
            "agree, or the kernel cache is stale."
        ),
        fixes=(
            (
                "Update the NVIDIA driver, or use the hashcat release that matches the "
                "installed CUDA version."
            ),
            (
                "Clear hashcat's kernel cache on the agent (the `kernels/` folder next to "
                "hashcat, or `~/.cache/hashcat`) and run again."
            ),
            (
                "Run `hashcat -b -m <mode>` on the agent by hand to see the full compiler "
                "output."
            ),
        ),
    ),
    _Rule(
        code="self_test",
        needles=(
            "self-test failed",
            "selftest failed",
        ),
        title="hashcat's self-test failed on a GPU",
        cause=(
            "The GPU returned a wrong answer for a known hash, usually because of a "
            "driver bug, an unstable overclock or a faulty card."
        ),
        fixes=(
            "Remove any overclock on the agent's GPUs.",
            "Update or roll back the GPU driver.",
            (
                "If one card always fails, exclude it with `-d` in custom arguments, or take "
                "the agent out of the pool."
            ),
        ),
    ),
    _Rule(
        code="skip_limit",
        needles=(
            "use of --skip/--limit is not supported",
            "--skip/--limit",
            "invalid --skip",
            "invalid --limit",
        ),
        title="The attack can't be split into chunks",
        cause=(
            "flamejob divides a job with hashcat's --skip/--limit. hashcat refuses those "
            "with --increment and with mask files, so every chunk fails."
        ),
        fixes=(
            (
                "Remove `--increment` (or `-i`) from the job's custom arguments; run one job "
                "per mask length instead."
            ),
            "Use a single mask instead of a mask file.",
        ),
    ),
    _Rule(
        code="bad_arguments",
        needles=(
            "invalid argument",
            "unknown option",
            "unrecognized option",
            "invalid option",
            "invalid mask",
            "syntax error in mask",
            "invalid hash-mode",
            "invalid attack-mode",
            "invalid hash type",
            "invalid value for",
        ),
        title="hashcat rejected the job's arguments",
        cause=(
            "An option, the mask or the hash mode was not accepted by the hashcat "
            "version on the agent."
        ),
        fixes=(
            (
                "Check the job's custom arguments and mask for typos; custom charsets are "
                "written `-1 ?l?d` and used as `?1`."
            ),
            (
                "Confirm the agent's hashcat supports the hash mode: `hashcat "
                "--example-hashes -m <mode>`."
            ),
            (
                "Agents may run different hashcat versions; an option new in one version "
                "fails on older agents."
            ),
        ),
    ),
    _Rule(
        code="hashcat_missing",
        needles=(
            "start: no such file",
            "start: the system cannot find",
            "start: program not found",
            "start: permission denied",
            "os error 2)",
        ),
        title="The agent could not start hashcat",
        cause=(
            "The hashcat binary the agent is configured to use is missing, not "
            "executable, or not on its PATH."
        ),
        fixes=(
            (
                "Check the agent's hashcat setting (`FJ_AGENT_HASHCAT` / `--hashcat`) points "
                "at the real binary."
            ),
            "Run that path by hand as the agent's service user, e.g. `hashcat --version`.",
            "On Linux, make sure the binary is executable (`chmod +x`).",
        ),
    ),
    _Rule(
        code="fetch_files",
        needles=(
            "fetch files:",
            "keyspace file fetch",
        ),
        title="The agent could not download the job's wordlist or rules",
        cause=(
            "The agent asks the server for each wordlist and rule file before it runs. "
            "That download failed: the file is gone, the server was unreachable, or the "
            "agent's disk is full."
        ),
        fixes=(
            (
                "Check the wordlist and rule files still exist on the Files page; re-upload "
                "any that were deleted."
            ),
            (
                "Check the agent can reach the server (its TLS certificate is trusted and "
                "the port is open)."
            ),
            (
                "Check free disk space in the agent's data directory (its `cache/` folder "
                "holds the files)."
            ),
        ),
    ),
    _Rule(
        code="disk",
        needles=(
            "no space left on device",
            "disk full",
            "write hash file:",
        ),
        title="Disk problem on the agent or server",
        cause=(
            "A file the run needs (hashes, outfile, restore file, cached wordlist) could "
            "not be written."
        ),
        fixes=(
            "Free disk space in the data directory of the machine that ran the chunk.",
            "Check the service user can write to that directory.",
        ),
    ),
    _Rule(
        code="permission",
        needles=(
            "permission denied",
            "access is denied",
        ),
        title="Permission denied",
        cause=(
            "The service account could not read or write a file it needs, or could not "
            "open the GPU device."
        ),
        fixes=(
            "Check ownership of the agent's data directory and of the hashcat folder.",
            "Check the service user is in the `video` group for GPU access.",
        ),
    ),
    _Rule(
        code="missing_input",
        needles=(
            "wordlist file",
            "job has no primary input",
            "needs a second input",
        ),
        title="The job's inputs are missing or incomplete",
        cause=(
            "A wordlist the job refers to was deleted, or the attack mode needs an input "
            "the job doesn't have (combinator and hybrid attacks need two)."
        ),
        fixes=(
            "Use \"run again\" and choose a wordlist that exists.",
            "For -a 1 pick two wordlists; for -a 6/-a 7 pick a wordlist and a mask.",
        ),
    ),
    _Rule(
        code="sizing",
        needles=(
            "could not size the job",
            "did not return a keyspace",
            "empty keyspace",
            "keyspace probe",
        ),
        title="The job's size could not be worked out",
        cause=(
            "Before a job starts, an agent runs `hashcat --keyspace` to measure it. The "
            "probe failed or got no answer three times, so the job was stopped rather "
            "than marked as searched."
        ),
        fixes=(
            (
                "Look at the reason after \"could not size the job\": if it quotes hashcat, "
                "fix that first (it is usually a bad mask, mode or input)."
            ),
            "Make sure at least one agent is online and idle, then run the job again.",
            (
                "If agents are slow to answer, check their load and network link to the "
                "server."
            ),
        ),
    ),
    _Rule(
        code="aborted",
        needles=(
            "exit code 2 ",
            "exit code 3 ",
            "exit code 4 ",
            "aborted by runtime",
            "aborted by checkpoint",
        ),
        title="hashcat stopped before finishing the chunk",
        cause=(
            "hashcat was told to stop: a `--runtime` limit or checkpoint in the custom "
            "arguments, or someone stopped it on the agent."
        ),
        fixes=(
            (
                "Remove `--runtime` from the job's custom arguments; flamejob already splits "
                "jobs into chunks."
            ),
            "Check nobody is stopping hashcat on the agent by hand.",
        ),
    ),
    _Rule(
        code="killed",
        needles=(
            "terminated by signal",
            "terminated by a signal",
        ),
        title="hashcat was killed",
        cause=(
            "The process was ended from outside, most often by the Linux out-of-memory "
            "killer, or the agent was restarted mid-run."
        ),
        fixes=(
            (
                "Check the agent's kernel log for the out-of-memory killer: `journalctl -k | "
                "grep -i oom`."
            ),
            "Check the agent service didn't restart: `journalctl -u flamejob-agent`.",
        ),
    ),
)

# A bare pre-v2.7.3 error: the cause was never recorded.
_NO_DETAIL = Diagnosis(
    code="no_detail",
    title="The cause was not recorded",
    cause=(
        "This job failed on a server or agent older than v2.7.3, which did not keep "
        "hashcat's output. flamejob only knows that a chunk failed on every retry."
    ),
    fixes=(
        (
            "Run the job again once the server and agents are on v2.7.3 or later; the "
            "cause will then show here."
        ),
        (
            "Meanwhile, look in the agent logs: `journalctl -u flamejob-agent` on Linux, "
            "the Event Log on Windows."
        ),
        (
            "The server logs agent-reported errors as \"agent reported error\": "
            "`journalctl -u flamejob-server | grep 'agent reported error'`."
        ),
    ),
)

_UNKNOWN = Diagnosis(
    code="unknown",
    title="No known cause matched",
    cause=(
        "flamejob doesn't recognise this message. The text above is exactly what "
        "hashcat or the agent reported."
    ),
    fixes=(
        "Search the message on the hashcat forum or wiki.",
        (
            "Re-run the hashcat command on the agent by hand with the same mode, attack "
            "and inputs to see the full output."
        ),
        (
            "Check the agent logs (`journalctl -u flamejob-agent`) around the time the "
            "chunk failed."
        ),
    ),
)


def _generic(error: str) -> Diagnosis:
    legacy = error.strip().lower() == "chunk failed after retries"
    return _NO_DETAIL if legacy else _UNKNOWN


def diagnose(error: str) -> list[Diagnosis]:
    """Likely causes for an error message, most specific first. Never empty."""
    hay = error.lower() + " "
    out = [
        Diagnosis(r.code, r.title, r.cause, r.fixes)
        for r in RULES
        if any(n in hay for n in r.needles)
    ]
    # "permission denied" while starting hashcat is the more specific rule.
    if any(d.code == "hashcat_missing" for d in out):
        out = [d for d in out if d.code != "permission"]
    return out or [_generic(error)]


def hashcat_exit_meaning(code: int) -> str:
    """What a hashcat exit code means. Unix reports hashcat's negative codes as
    256 + code (so -1 arrives as 255); both forms are accepted."""
    c = code - 256 if code > 127 else code
    known = {
        0: "cracked",
        1: "exhausted",
        2: "aborted",
        3: "aborted by checkpoint",
        4: "aborted by runtime",
        -1: "error",
        -2: "GPU watchdog alarm (temperature limit reached)",
    }
    if c in known:
        return known[c]
    return "backend or device error" if c < -2 else "unrecognised exit code"


def redact_error(s: str) -> str:
    """Remove hash material from hashcat's parse errors before an error is stored
    or shown. Line numbers stay."""
    # Rust's str::lines splits on \n (dropping one \r) and ignores a final newline;
    # splitlines() would also split on exotic separators.
    lines = s.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return "\n".join(_redact_line(x[:-1] if x.endswith("\r") else x) for x in lines)


def _redact_line(line: str) -> str:
    # `... on line N (HASH): reason`
    at = line.find(" on line ")
    if at != -1:
        rest = line[at:]
        opn, close = rest.find(" ("), rest.rfind("): ")
        if opn != -1 and close != -1 and opn < close:
            return f"{line[:at]}{rest[:opn]} (\u2026){rest[close + 1:]}"
    # `Hash 'HASH': reason`
    stripped = line.lstrip()
    if stripped.startswith("Hash '"):
        rest = stripped[len("Hash '") :]
        end = rest.rfind("': ")
        if end != -1:
            indent = line[: len(line) - len(stripped)]
            return f"{indent}Hash '\u2026'{rest[end + 1:]}"
    return line
