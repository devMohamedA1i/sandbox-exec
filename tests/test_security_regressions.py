import pytest

from agent_sandbox_exec.core import SandboxExec


def test_rejects_string_argv_nul_bytes_and_bad_timeout():
    sb = SandboxExec(["echo"])
    with pytest.raises(ValueError):
        sb.validate_command("echo hi")
    with pytest.raises(ValueError):
        sb.validate_command(["echo", "bad\x00arg"])
    with pytest.raises(ValueError):
        SandboxExec(["echo"], timeout=float("nan"))
