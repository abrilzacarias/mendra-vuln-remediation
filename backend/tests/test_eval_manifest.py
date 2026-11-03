"""eval.manifest: hashes stable across line endings, and the freeze that keeps
one run from mixing two configurations."""

import json

import pytest

from eval import manifest


def _host(dirty=False):
    return {
        "collected_at": "2026-10-30T00:00:00+00:00",
        "mendra": {"commit": "abc123", "branch": "eval-v2", "tags": ["eval-v2"], "dirty": dirty,
                   "dirty_paths": ["M x.py"] if dirty else []},
        "hardware": {"gpus": [{"name": "RTX 3060"}]},
        "docker": {"image": "img"},
    }


@pytest.fixture
def runs(tmp_path, monkeypatch):
    monkeypatch.setattr(manifest, "RUNS_DIR", tmp_path)
    monkeypatch.setattr(manifest, "collect_frozen", lambda: {"model": {"digest": "d1"}, "inference": {"seed": 42}})
    return tmp_path


def _write_host(runs, run_id, **kw):
    (runs / run_id).mkdir(parents=True, exist_ok=True)
    (runs / run_id / "host.json").write_text(json.dumps(_host(**kw)), encoding="utf-8")


def test_hash_ignores_line_endings(tmp_path):
    lf, crlf = tmp_path / "a" / "f.txt", tmp_path / "b" / "f.txt"
    lf.parent.mkdir()
    crlf.parent.mkdir()
    lf.write_bytes(b"one\ntwo\n")
    crlf.write_bytes(b"one\r\ntwo\r\n")
    assert manifest.sha256_normalized(lf) == manifest.sha256_normalized(crlf)
    assert manifest.sha256_normalized(lf) != manifest.sha256_normalized(tmp_path / "a")


def test_build_records_frozen_config_and_batches(runs):
    _write_host(runs, "r1")
    first = manifest.build("r1")
    second = manifest.build("r1")
    assert first["frozen"] == {"model": {"digest": "d1"}, "inference": {"seed": 42}}
    assert second["batches"][1]["mendra_commit"] == "abc123" and len(second["batches"][1]["harness_sha256"]) == 64
    assert second["tag"] == "eval-v2"
    assert len(second["batches"]) == 2


def test_build_refuses_a_dirty_tree(runs):
    _write_host(runs, "r1", dirty=True)
    with pytest.raises(SystemExit, match="dirty"):
        manifest.build("r1")


def test_build_refuses_a_changed_configuration(runs, monkeypatch):
    _write_host(runs, "r1")
    manifest.build("r1")
    monkeypatch.setattr(manifest, "collect_frozen", lambda: {"model": {"digest": "d2"}, "inference": {"seed": 42}})
    with pytest.raises(SystemExit, match=r"model\.digest"):
        manifest.build("r1")


def test_build_needs_the_host_half(runs):
    with pytest.raises(SystemExit, match="host.json missing"):
        manifest.build("nohost")
