"""Allowlisted subprocess runner with sanitized environment and process-tree cleanup."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence

from backend.core.errors import ExternalToolError
from backend.core.security import redact_secrets

ALLOWED_EXECUTABLES = frozenset({"git", "semgrep", "osv-scanner"})
_SAFE_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "PATHEXT",
    "WINDIR",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
)


@dataclass(frozen=True, slots=True)
class SubprocessResult:
    command: str
    returncode: int
    stdout: str
    stderr: str


def _normalize_exe_name(executable: str) -> str:
    name = Path(executable).name.lower()
    for suffix in (".exe", ".cmd", ".bat"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    return name


def _terminate_process_tree(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    else:
        proc.kill()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


class SubprocessManager:
    """Executes allowlisted external binaries without a shell and with bounded timeouts."""

    def __init__(self, allowed_executables: frozenset[str] = ALLOWED_EXECUTABLES) -> None:
        self.allowed_executables = allowed_executables

    def is_available(self, executable: str) -> bool:
        norm = _normalize_exe_name(executable)
        if norm not in self.allowed_executables:
            return False
        return shutil.which(executable) is not None

    def _build_env(self, extra_env: Mapping[str, str] | None = None) -> dict[str, str]:
        env: dict[str, str] = {}
        for key in _SAFE_ENV_KEYS:
            val = os.environ.get(key)
            if val is not None:
                env[key] = val
        if extra_env:
            for k, v in extra_env.items():
                env[str(k)] = str(v)
        return env

    def run(
        self,
        executable: str,
        args: Sequence[str],
        *,
        cwd: Path | str | None = None,
        timeout_seconds: float = 120.0,
        extra_env: Mapping[str, str] | None = None,
    ) -> SubprocessResult:
        norm = _normalize_exe_name(executable)
        if norm not in self.allowed_executables:
            raise ExternalToolError(
                f"Executable {executable!r} is not in the allowlist.",
                details={"allowed": sorted(self.allowed_executables)},
            )

        resolved_exe = shutil.which(executable)
        if resolved_exe is None:
            raise ExternalToolError(
                f"Executable {executable!r} was not found on PATH.",
                details={"executable": executable},
            )

        cmd = [resolved_exe, *[str(a) for a in args]]
        env = self._build_env(extra_env)

        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            _terminate_process_tree(proc)
            raise ExternalToolError(
                f"Command {norm!r} timed out after {timeout_seconds}s.",
                details={"command": norm, "timeout_seconds": timeout_seconds},
            ) from exc

        return SubprocessResult(
            command=norm,
            returncode=int(proc.returncode),
            stdout=stdout,
            stderr=str(redact_secrets(stderr)),
        )

    def run_git_with_credentials(
        self,
        args: Sequence[str],
        *,
        cwd: Path | str | None = None,
        timeout_seconds: float = 120.0,
        username: str | None = None,
        token: str | None = None,
    ) -> SubprocessResult:
        """Invoke git with GIT_TERMINAL_PROMPT=0 and a transient GIT_ASKPASS helper cleaned up in finally."""
        extra_env: dict[str, str] = {"GIT_TERMINAL_PROMPT": "0"}
        temp_dir_obj: tempfile.TemporaryDirectory[str] | None = None
        try:
            if token is not None:
                temp_dir_obj = tempfile.TemporaryDirectory(prefix="phx_git_askpass_")
                temp_dir = Path(temp_dir_obj.name)
                if os.name == "nt":
                    helper_path = temp_dir / "askpass.cmd"
                    # Read credential from env var inside the transient helper so token never hits disk args.
                    helper_path.write_text(
                        "@echo off\r\n"
                        'set "PROMPT=%~1"\r\n'
                        'echo %PROMPT% | findstr /I "Username" >nul\r\n'
                        "if %errorlevel%==0 (\r\n"
                        "  echo %PHOENIX_GIT_USER%\r\n"
                        ") else (\r\n"
                        "  echo %PHOENIX_GIT_TOKEN%\r\n"
                        ")\r\n",
                        encoding="utf-8",
                    )
                else:
                    helper_path = temp_dir / "askpass.sh"
                    helper_path.write_text(
                        "#!/bin/sh\n"
                        'case "$1" in\n'
                        '  *Username*) printf "%s\\n" "$PHOENIX_GIT_USER" ;;\n'
                        '  *) printf "%s\\n" "$PHOENIX_GIT_TOKEN" ;;\n'
                        "esac\n",
                        encoding="utf-8",
                    )
                    os.chmod(helper_path, 0o700)

                extra_env["GIT_ASKPASS"] = str(helper_path)
                extra_env["PHOENIX_GIT_USER"] = username or "x-access-token"
                extra_env["PHOENIX_GIT_TOKEN"] = token

            return self.run(
                "git",
                args,
                cwd=cwd,
                timeout_seconds=timeout_seconds,
                extra_env=extra_env,
            )
        finally:
            if temp_dir_obj is not None:
                temp_dir_obj.cleanup()
