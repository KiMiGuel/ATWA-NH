from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _script_code() -> str:
    lines = (ROOT / "install.sh").read_text().splitlines()
    return "\n".join(line for line in lines if not line.lstrip().startswith("#"))


def test_install_script_is_chroot_local() -> None:
    code = _script_code()
    assert "sysconfig" in code
    assert "/system" not in code
    assert "/sdcard" not in code


def test_install_script_excludes_removed_tools() -> None:
    code = _script_code()
    assert "apt install" not in code
    assert "sudo" not in code
    assert "airmon-ng" not in code


def test_console_script_is_declared() -> None:
    text = (ROOT / "pyproject.toml").read_text()
    assert "[project.scripts]" in text
    assert 'atwa-nh = "atwa_nh.cli:main"' in text


def test_dependencies_are_minimal() -> None:
    text = (ROOT / "pyproject.toml").read_text()
    for unused in ("dpkt", "cryptography", "pycryptodome"):
        assert unused not in text
    assert "scapy" in text


def test_install_script_checks_scapy() -> None:
    code = _script_code()
    assert "import scapy" in code


def test_readme_documents_custom_command() -> None:
    text = (ROOT / "README.md").read_text()
    assert "Custom Command" in text
    assert "/usr/bin/python3 -m atwa_nh scan --iface" in text


def test_docs_have_custom_command_snippet() -> None:
    text = (ROOT / "docs/nethunter.md").read_text()
    assert "atwa_nh scan" in text
