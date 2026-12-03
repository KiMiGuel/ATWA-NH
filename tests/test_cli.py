import runpy
import sys

import pytest


def test_help_exits_zero(capsys) -> None:
    from atwa_nh.cli import main

    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    assert "usage:" in capsys.readouterr().out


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
        "verify-capture": ["--file", "capture.pcap"],
    }
    for name in COMMANDS:
        args = build_parser().parse_args([name, "--iface", "wlan7", *extra.get(name, [])])
        assert args.iface == "wlan7"


def test_allow_sta_flag_on_every_command() -> None:
    from atwa_nh.cli import COMMANDS, build_parser

    extra = {
        "deauth": ["--bssid", "aa:bb:cc:dd:ee:ff", "--client", "11:22:33:44:55:66"],
        "verify-capture": ["--file", "capture.pcap"],
    }
    for name in COMMANDS:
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


def test_cli_reports_domain_errors_without_traceback(monkeypatch, capsys) -> None:
    from atwa_nh import cli

    def boom(args):
        raise cli.UnsupportedInterfaceError("wlan0 is the Android STA interface")

    monkeypatch.setattr(cli, "_dispatch", boom)
    # Domain/device failures are exit 1; argparse misuse stays at 2.
    assert cli.main(["scan"]) == 1
    assert "error: wlan0 is the Android STA interface" in capsys.readouterr().err


def test_module_entrypoint_invokes_cli_main(monkeypatch) -> None:
    from atwa_nh import cli

    called: list[object] = []
    monkeypatch.setattr(cli, "main", lambda argv=None: called.append(argv) or 0)
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("atwa_nh", run_name="__main__")
    assert exc.value.code == 0
    assert called == [None]
