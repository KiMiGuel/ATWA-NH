from pathlib import Path


def test_check_deps_reports_missing_binaries(monkeypatch, tmp_path: Path) -> None:
    from atwa_nh.deps import check_deps

    monkeypatch.setenv("PATH", str(tmp_path))
    assert check_deps() == ["ethtool", "ip", "iw", "pkill"]


def test_check_deps_accepts_available_binaries(monkeypatch, tmp_path: Path) -> None:
    from atwa_nh.deps import check_deps

    for name in ("ethtool", "ip", "iw", "pkill"):
        fake = tmp_path / name
        fake.write_text("#!/bin/sh\nexit 0\n")
        fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert check_deps() == []


def test_resolve_outdir_ignores_sudo_user(monkeypatch, tmp_path: Path) -> None:
    from atwa_nh import paths

    # Isolate the HOME fallback from a real device that has the shared
    # NetHunter output directory mounted and writable.
    monkeypatch.setattr(paths, "SHARED_CANDIDATES", ())
    monkeypatch.delenv("SUDO_USER", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    out = paths.resolve_outdir()
    assert out == tmp_path / ".atwa-nh"
    assert out.is_dir()


def test_check_all_reports_feature_and_install_hint(monkeypatch, tmp_path: Path) -> None:
    from atwa_nh.deps import check_all, describe_missing

    monkeypatch.setenv("PATH", str(tmp_path))
    statuses = check_all()
    required_names = [s.name for s in statuses if s.required]
    assert required_names == ["ethtool", "ip", "iw", "pkill"]
    assert all(status.required and not status.found for status in statuses if status.required)
    assert all(status.feature and status.install for status in statuses if status.required)
    hints = describe_missing()
    assert len(hints) >= 4  # all required tools missing
    assert "apt install" in hints[0]
