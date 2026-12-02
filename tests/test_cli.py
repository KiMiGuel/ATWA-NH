import importlib.metadata
import io
import runpy
import sys
import types

import pytest


def test_help_exits_zero(capsys) -> None:
    from atwa_nh.cli import main

    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    assert "usage:" in capsys.readouterr().out


def test_version_flag_reports_current_version(capsys) -> None:
    from atwa_nh.cli import main

    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    expected = importlib.metadata.version("atwa-nh")
    assert f"atwa-nh {expected}" in capsys.readouterr().out


def test_no_args_without_tty_prints_help(monkeypatch, capsys) -> None:
    from atwa_nh import cli

    fake_sys = types.SimpleNamespace(
        argv=["atwa-nh"],
        stdin=types.SimpleNamespace(isatty=lambda: False),
        stderr=io.StringIO(),
    )
    monkeypatch.setattr(cli, "sys", fake_sys)
    assert cli.main() == 0
    assert "usage:" in capsys.readouterr().out


def test_scan_help_documents_duration_default(capsys) -> None:
    from atwa_nh.cli import main

    with pytest.raises(SystemExit):
        main(["scan", "--help"])
    text = capsys.readouterr().out
    assert "default: 5.0" in text
    assert "managed" in text.lower()


def test_deauth_help_documents_count_default(capsys) -> None:
    from atwa_nh.cli import main

    with pytest.raises(SystemExit):
        main(["deauth", "--help"])
    assert "default: 1" in capsys.readouterr().out


def test_verify_capture_reports_missing_file_friendly(capsys) -> None:
    from atwa_nh.cli import main

    assert main(["verify-capture", "--file", "/no/such/capture.pcap"]) == 2
    err = capsys.readouterr().err
    assert "cannot read capture file" in err
    assert "/no/such/capture.pcap" in err


def test_unknown_command_exits_two() -> None:
    from atwa_nh.cli import main

    with pytest.raises(SystemExit) as exc:
        main(["bogus"])
    assert exc.value.code == 2


def test_no_crack_or_gui_subcommands() -> None:
    from atwa_nh.cli import build_parser

    parser = build_parser()
    subparsers = [a for a in parser._actions if getattr(a, "choices", None) is not None][0]
    choices = set(subparsers.choices)
    assert "crack" not in choices
    assert "gui" not in choices
    assert "scan" in choices


def test_iface_flag_accepted_and_forwarded(monkeypatch) -> None:
    from atwa_nh import cli

    seen = {}

    def capture(args):
        seen["iface"] = args.iface
        return 0

    monkeypatch.setattr(cli, "_dispatch", capture)
    assert cli.main(["scan", "--iface", "wlan9"]) == 0
    assert seen["iface"] == "wlan9"


def test_iface_flag_on_every_on_air_command() -> None:
    from atwa_nh.cli import COMMANDS, build_parser

    extra = {
        "deauth": ["--bssid", "aa:bb:cc:dd:ee:ff", "--client", "11:22:33:44:55:66"],
    }
    for name in COMMANDS:
        if name == "verify-capture":
            continue
        args = build_parser().parse_args([name, "--iface", "wlan7", *extra.get(name, [])])
        assert args.iface == "wlan7"


@pytest.mark.parametrize("extra", [["--iface", "wlan7"], ["--allow-sta"]])
def test_verify_capture_rejects_no_op_flags(extra) -> None:
    from atwa_nh.cli import build_parser

    with pytest.raises(SystemExit) as exc:
        build_parser().parse_args(["verify-capture", "--file", "cap.pcap", *extra])
    assert exc.value.code == 2


def test_allow_sta_flag_on_every_on_air_command() -> None:
    from atwa_nh.cli import COMMANDS, build_parser

    extra = {
        "deauth": ["--bssid", "aa:bb:cc:dd:ee:ff", "--client", "11:22:33:44:55:66"],
    }
    for name in COMMANDS:
        if name == "verify-capture":
            continue
        args = build_parser().parse_args([name, "--allow-sta", *extra.get(name, [])])
        assert args.allow_sta is True


def test_allow_sta_flag_is_forwarded(monkeypatch) -> None:
    from atwa_nh import cli

    seen = {}
    monkeypatch.setattr(cli, "_dispatch", lambda args: seen.update(allow_sta=args.allow_sta) or 0)
    assert cli.main(["scan", "--allow-sta"]) == 0
    assert seen["allow_sta"] is True


def test_command_specific_arguments() -> None:
    from atwa_nh.cli import build_parser

    parser = build_parser()
    deauth = parser.parse_args(
        ["deauth", "--bssid", "aa:bb:cc:dd:ee:ff", "--client", "11:22:33:44:55:66", "--count", "2"]
    )
    assert deauth.bssid == "aa:bb:cc:dd:ee:ff"
    assert deauth.count == 2
    scan = parser.parse_args(["scan", "--duration", "3"])
    assert scan.duration == 3.0
    verify = parser.parse_args(["verify-capture", "--file", "cap.pcap"])
    assert verify.file == "cap.pcap"


def test_cli_import_does_not_load_command_modules() -> None:
    import atwa_nh.cli  # noqa: F401

    assert "atwa_nh.commands.scan" not in sys.modules


def test_cli_explains_raw_socket_permission_errors(capsys) -> None:
    from atwa_nh import cli

    cli._report_error(
        "cannot open raw socket: [Errno 1] Operation not permitted",
        cli.CAPTURE_SOCKET_HINT,
    )
    err = capsys.readouterr().err
    assert "sudo" in err
    assert "CAP_NET_RAW" in err


def test_cli_reports_domain_errors_without_traceback(monkeypatch, capsys) -> None:
    from atwa_nh import cli

    def boom(args):
        raise cli.UnsupportedInterfaceError("wlan0 is the Android STA interface")

    monkeypatch.setattr(cli, "_dispatch", boom)
    assert cli.main(["scan"]) == 2
    assert "error: wlan0 is the Android STA interface" in capsys.readouterr().err


def test_scan_command_renders_bordered_table(capsys) -> None:
    from atwa_nh.cli import build_parser
    from atwa_nh.commands import scan as scan_command
    from atwa_nh.models import AccessPoint

    cap = types.SimpleNamespace(iface="wlan1", current_mode="managed")
    aps = [
        AccessPoint(
            bssid="aa:bb:cc:dd:ee:01", ssid="Home", channel=6,
            security="WPA2", signal=-42,
        )
    ]

    args = build_parser().parse_args(["scan", "--iface", "wlan1", "--managed"])
    assert scan_command.main(args, detect=lambda _: cap, managed_scan=lambda _: aps) == 0
    out = capsys.readouterr().out
    assert "┌" in out and "└" in out
    assert "BSSID" in out and "Home" in out and "\t" not in out


def test_capture_commands_accept_optional_trigger_target() -> None:
    from atwa_nh.cli import build_parser

    parser = build_parser()
    for name in ("handshake", "pmkid"):
        args = parser.parse_args(
            [name, "--iface", "wlan1", "--duration", "6", "--bssid", "aa:bb:cc:dd:ee:01"]
        )
        assert args.bssid == "aa:bb:cc:dd:ee:01"
        assert args.client is None
        args = parser.parse_args(
            [name, "--bssid", "aa:bb:cc:dd:ee:01", "--client", "11:22:33:44:55:66"]
        )
        assert args.client == "11:22:33:44:55:66"


def test_module_entrypoint_invokes_cli_main(monkeypatch) -> None:
    from atwa_nh import cli

    called: list[object] = []
    monkeypatch.setattr(cli, "main", lambda argv=None: called.append(argv) or 0)
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("atwa_nh", run_name="__main__")
    assert exc.value.code == 0
    assert called == [None]
