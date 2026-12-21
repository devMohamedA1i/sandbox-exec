"""Allowlisted subprocess execution with scrubbed env and rlimits."""

from __future__ import annotations

import contextlib
import math
import os
import resource
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class ExecResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False
    command: tuple[str, ...] = ()

    def to_dict(self):
        return {
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": self.timed_out,
            "command": list(self.command),
        }


def _decode(value):
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _limits(cpu_seconds, memory_mb, max_files):
    def apply():
        # Some platforms (notably macOS) reject finite RLIMIT_AS values in
        # setrlimit; apply each limit best-effort so exec never fails here.
        limits = []
        if cpu_seconds:
            limits.append((resource.RLIMIT_CPU, int(cpu_seconds)))
        if memory_mb:
            limits.append((resource.RLIMIT_AS, int(memory_mb) * 1024 * 1024))
        if max_files:
            limits.append((resource.RLIMIT_NOFILE, int(max_files)))
        for limit_resource, value in limits:
            with contextlib.suppress(ValueError, OSError):
                resource.setrlimit(limit_resource, (value, value))

    return apply


class SandboxExec:
    def __init__(
        self,
        allowed_binaries,
        workdir=".",
        timeout=10.0,
        cpu_seconds=5,
        memory_mb=1024,
        max_files=256,
        env_allowlist=("PATH", "LANG", "LC_ALL"),
        extra_env=None,
    ):
        timeout_val = float(timeout)
        if not math.isfinite(timeout_val) or timeout_val <= 0:
            raise ValueError("timeout must be a positive finite number")
        self.allowed = {Path(b).name: str(b) for b in allowed_binaries if str(b).strip()}
        self.workdir = Path(workdir).resolve()
        self.timeout = timeout_val
        self.cpu_seconds = cpu_seconds
        self.memory_mb = memory_mb
        self.max_files = max_files
        self.env_allowlist = tuple(env_allowlist)
        self.extra_env = dict(extra_env or {})

    def scrub_env(self):
        env = {k: os.environ[k] for k in self.env_allowlist if k in os.environ}
        env.update(self.extra_env)
        return env

    def validate_command(self, argv):
        if isinstance(argv, (str, bytes)):
            raise ValueError("argv must be a sequence of arguments, not a string")
        args = [str(a) for a in argv]
        if not args:
            raise ValueError("command is empty")
        if any("\x00" in a for a in args):
            raise ValueError("NUL byte not allowed in command arguments")
        program = Path(args[0]).name
        if not program or program not in self.allowed:
            raise ValueError(f"binary not allowlisted: {args[0]}")
        return [self.allowed[program], *args[1:]]

    def run(self, argv, input_text=None):
        command = self.validate_command(argv)
        try:
            result = subprocess.run(
                command,
                cwd=str(self.workdir),
                env=self.scrub_env(),
                input=input_text,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                preexec_fn=_limits(self.cpu_seconds, self.memory_mb, self.max_files),
                check=False,
            )
            return ExecResult(
                result.returncode, result.stdout, result.stderr, False, tuple(command)
            )
        except subprocess.TimeoutExpired as exc:
            return ExecResult(
                124,
                _decode(exc.stdout),
                _decode(exc.stderr) or "timeout",
                True,
                tuple(command),
            )
