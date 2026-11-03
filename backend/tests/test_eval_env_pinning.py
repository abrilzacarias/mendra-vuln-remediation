"""eval.prepare date pinning: every pip call goes through uv (so the cutoff
holds), and the interpreter follows the cutoff date."""

from datetime import UTC, datetime

import pytest

from eval.prepare import _uv_config, command_env, env_spec, python_for, uv_pip


@pytest.mark.parametrize("cmd, expected", [
    ("python -m pip install -U pip wheel", "uv pip install -U pip wheel"),
    ("pip install -e .", "uv pip install -e ."),
    ("pip3 install x", "uv pip install x"),
    ("sh -c 'pip install -r requirements.txt && python -m pytest -q'",
     "sh -c 'uv pip install -r requirements.txt && python -m pytest -q'"),
    ("sh -c 'pip install -r a.txt && pip install --no-deps -e . && python -m pytest'",
     "sh -c 'uv pip install -r a.txt && uv pip install --no-deps -e . && python -m pytest'"),
    ("AIOHTTP_NO_EXTENSIONS=1 pip install --no-build-isolation -e .",
     "AIOHTTP_NO_EXTENSIONS=1 uv pip install --no-build-isolation -e ."),
    ("pip install -e '.[tests]' || true", "uv pip install -e '.[tests]' || true"),
    ("uv pip install -q pytest", "uv pip install -q pytest"),
    ("pipenv install", "pipenv install"),
    ("python -m pytest -p no:pip", "python -m pytest -p no:pip"),
    ("git submodule update --init", "git submodule update --init"),
])
def test_pip_is_rewritten_only_in_command_position(cmd, expected):
    assert uv_pip(cmd) == expected


@pytest.mark.parametrize("day, minor", [
    ("2017-03-01", "3.8"),   # below the floor: the oldest baked interpreter
    ("2020-10-13", "3.8"),
    ("2020-10-14", "3.8"),
    ("2021-10-05", "3.9"),   # 3.9.0 + one year
    ("2022-10-04", "3.10"),
    ("2023-10-24", "3.11"),
    ("2026-01-01", "3.11"),  # ceiling: the newest baked interpreter
])
def test_interpreter_is_the_newest_minor_a_year_old(day, minor):
    assert python_for(datetime.fromisoformat(f"{day}T12:00:00+00:00")) == minor


def test_env_spec_normalizes_the_cutoff_to_utc():
    spec = env_spec(datetime.fromisoformat("2023-05-22T10:00:00-03:00"), "fixed_commit abc")
    assert spec == {"cutoff": "2023-05-22T13:00:00Z", "cutoff_basis": "fixed_commit abc", "python": "3.10",
                    "build_tools_cutoff": "2023-05-22T13:00:00Z", "test_tools_cutoff": "2023-05-22T13:00:00Z"}
    assert datetime.fromisoformat(spec["cutoff"].replace("Z", "+00:00")).tzinfo == UTC


def test_build_tools_are_floored_at_the_first_pep660_setuptools():
    spec = env_spec(datetime(2017, 11, 7, tzinfo=UTC), "fixed_commit old")
    assert spec["cutoff"] == "2017-11-07T00:00:00Z"
    assert spec["build_tools_cutoff"] == "2022-08-11T13:56:49Z"
    config = _uv_config(spec)
    assert '"setuptools" = "2022-08-11T13:56:49Z"' in config and '"wheel" = "2022-08-11T13:56:49Z"' in config


def test_test_tools_are_never_older_than_the_interpreter():
    spec = env_spec(datetime(2018, 3, 5, tzinfo=UTC), "fixed_commit old")
    assert spec["python"] == "3.8" and spec["cutoff"] == "2018-03-05T00:00:00Z"
    assert spec["test_tools_cutoff"] == "2019-10-14T00:00:00Z"
    config = _uv_config(spec)
    assert '"pytest" = "2019-10-14T00:00:00Z"' in config and '"pluggy" = "2019-10-14T00:00:00Z"' in config
    assert 'exclude-newer = "2018-03-05T00:00:00Z"' in config
    # once the interpreter is a year old at the cutoff, the floor never binds
    assert env_spec(datetime(2023, 5, 22, tzinfo=UTC), "")["test_tools_cutoff"] == "2023-05-22T00:00:00Z"


def test_commands_with_their_own_index_run_without_the_cutoff(tmp_path):
    checkout = tmp_path / "vulnerable"
    venv = tmp_path / "vulnerable.venv"
    venv.mkdir()
    (venv / ".mendra_uv.toml").write_text(_uv_config(env_spec(datetime(2024, 1, 1, tzinfo=UTC), "x")))
    assert "UV_CONFIG_FILE" in command_env(checkout, "uv pip install -e .")
    assert "UV_CONFIG_FILE" not in command_env(
        checkout, "uv pip install --index-url https://download.pytorch.org/whl/cpu 'torch==2.4.0'")


def test_pytest_runs_with_native_tracebacks(tmp_path):
    (tmp_path / "project.venv").mkdir()
    env = command_env(tmp_path / "project", "python -m pytest -q")
    assert env["PYTEST_ADDOPTS"].split() == [f"--rootdir={tmp_path / 'project'}", "-rfE", "--tb=native"]


def test_an_exempt_package_escapes_only_its_own_cutoff(tmp_path):
    import json

    venv = tmp_path / "project.venv"
    venv.mkdir()
    spec = env_spec(datetime(2024, 1, 1, tzinfo=UTC), "x")
    (venv / ".mendra_env.json").write_text(json.dumps(spec))
    (venv / ".mendra_uv.toml").write_text(_uv_config(spec))
    env = command_env(tmp_path / "project", "pip install -r requirements.txt", exempt=("requests",))
    config = open(env["UV_CONFIG_FILE"]).read()
    assert 'exclude-newer = "2024-01-01T00:00:00Z"' in config
    assert '"requests" = "2100-01-01T00:00:00Z"' in config
    assert command_env(tmp_path / "project", "pip install x")["UV_CONFIG_FILE"].endswith(".mendra_uv.toml")
