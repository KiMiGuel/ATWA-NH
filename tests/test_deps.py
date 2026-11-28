from pathlib import Path


def test_check_deps_reports_missing_binaries(monkeypatch, tmp_path: Path) -> None:
    from atwa_nh.deps import check_deps

    monkeypatch.setenv("PATH", str(tmp_path))
    assert check_deps() == ["iw", "ip"]


def test_check_deps_accepts_available_binaries(monkeypatch, tmp_path: Path) -> None:
    from atwa_nh.deps import check_deps

    for name in ("iw", "ip"):
        fake = tmp_path / name
        fake.write_text("#!/bin/sh\nexit 0\n")
        fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert check_deps() == []


def test_resolve_outdir_ignores_sudo_user(monkeypatch, tmp_path: Path) -> None:
    from atwa_nh.paths import resolve_outdir

    monkeypatch.delenv("SUDO_USER", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    out = resolve_outdir()
    assert out == tmp_path / ".atwa-nh"
    assert out.is_dir()
