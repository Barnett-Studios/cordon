"""The live smokes must fail when the container fails for any other reason.

A fake `docker` on PATH stands in for the daemon, so this needs none. Each scenario runs the
real egress and OOM smokes, through the real bin/cordon-run.sh, in a child pytest.
"""
import os
import pathlib
import subprocess
import sys

import pytest

SMOKE = pathlib.Path(__file__).resolve().parent / "test_cordon_live_smoke.py"

FAKE_DOCKER = r'''#!/usr/bin/env python3
import os
import sys

scenario = os.environ["FAKE_DOCKER_SCENARIO"]
command, args = sys.argv[1], " ".join(sys.argv[2:])

if command == "info":
    sys.exit(1 if scenario == "no-daemon" else 0)
if command != "run":
    sys.exit(0)


def done(code, out="", err=""):
    sys.stdout.write(out)
    sys.stderr.write(err)
    sys.exit(code)


if scenario == "missing-image":
    done(125, err="docker: Error response from daemon: pull access denied\n")
if scenario == "script-crash":
    done(1, err="Traceback (most recent call last):\nSyntaxError: invalid syntax\n")

egress = "create_connection" in args or "urlopen" in args
sandboxed = "--network none" in args
if egress:
    if scenario == "open-network" or not sandboxed:
        done(0, out="ATTEMPTING\nCONNECTED\n")
    reason = "ETIMEDOUT" if scenario == "other-network-error" else "ENETUNREACH"
    done(3, out="ATTEMPTING\nCONNECT_FAILED " + reason + "\n")

if "3 * 1024**3" not in args:
    done(0, out="67108864\noom_kill 0\n")
if scenario == "sigkill-without-oom":
    done(137, out="oom_kill 0\n")
if scenario == "allocation-refused":
    done(1, out="oom_kill 0\n", err="MemoryError\n")
done(137, out="oom_kill 1\n")
'''


def _smoke(tmp_path, scenario, selected="egress or memory", **env):
    fake = tmp_path / "bin" / "docker"
    fake.parent.mkdir()
    fake.write_text(FAKE_DOCKER)
    fake.chmod(0o755)
    child_env = {k: v for k, v in os.environ.items() if k != "CI"}
    child_env.update(
        PATH=f"{fake.parent}{os.pathsep}{os.environ['PATH']}",
        FAKE_DOCKER_SCENARIO=scenario,
        CORDON_LIVE_SMOKES="1",
        **env,
    )
    result = subprocess.run(
        [sys.executable, "-m", "pytest", str(SMOKE), "-k", selected, "-q", "-p", "no:cacheprovider"],
        capture_output=True,
        text=True,
        env=child_env,
        timeout=120,
    )
    return result.returncode, result.stdout + result.stderr


def test_a_working_sandbox_passes_both_smokes(tmp_path):
    code, out = _smoke(tmp_path, "sandbox")
    assert code == 0 and "2 passed" in out, out


@pytest.mark.parametrize("scenario", ["missing-image", "script-crash"])
def test_an_unrelated_container_failure_fails_both_smokes(tmp_path, scenario):
    code, out = _smoke(tmp_path, scenario)
    assert code == 1 and "2 failed" in out, out


@pytest.mark.parametrize(
    "scenario, selected",
    [
        ("open-network", "egress"),
        ("other-network-error", "egress"),
        ("sigkill-without-oom", "memory"),
        ("allocation-refused", "memory"),
    ],
)
def test_a_failure_that_is_not_the_boundary_fails_its_smoke(tmp_path, scenario, selected):
    code, out = _smoke(tmp_path, scenario, selected)
    assert code == 1 and "1 failed" in out, out


def test_ci_cannot_skip_a_live_smoke(tmp_path):
    code, out = _smoke(tmp_path, "no-daemon", CI="true")
    assert code != 0 and "skipped" not in out, out


def test_outside_ci_a_missing_daemon_still_skips(tmp_path):
    code, out = _smoke(tmp_path, "no-daemon")
    assert code == 0 and "2 skipped" in out, out
