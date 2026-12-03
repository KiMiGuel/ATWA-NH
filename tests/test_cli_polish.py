import pytest


def test_version_flag_reports_package_version(capsys) -> None:
    from atwa_nh import __version__
    from atwa_nh.cli import main

    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_help_lists_commands_before_options(capsys) -> None:
    from atwa_nh.cli import main

    with pytest.raises(SystemExit):
        main(["--help"])
    text = capsys.readouterr().out
    assert text.index("COMMANDS") < text.index("OPTIONS")
    assert "injection-test" in text
    assert "{scan," not in text  # NG-style metavar noise is gone
    assert "Run 'atwa-nh <command> --help'" in text


def test_per_command_help_has_description(capsys) -> None:
    from atwa_nh.cli import main

    with pytest.raises(SystemExit):
        main(["verify-capture", "--help"])
    text = capsys.readouterr().out
    assert "--detail" in text
    assert "report handshake classes" in text


def test_mac_addresses_are_validated() -> None:
    from atwa_nh.cli import build_parser

    with pytest.raises(SystemExit) as exc:
        build_parser().parse_args(["deauth", "--bssid", "nope", "--client", "aa:bb:cc:dd:ee:ff"])
    assert exc.value.code == 2


def test_non_positive_duration_is_rejected() -> None:
    from atwa_nh.cli import build_parser

    with pytest.raises(SystemExit) as exc:
        build_parser().parse_args(["scan", "--duration", "0"])
    assert exc.value.code == 2


def test_verify_capture_still_accepts_legacy_iface_flag() -> None:
    from atwa_nh.cli import build_parser

    args = build_parser().parse_args(["verify-capture", "--file", "a.pcap", "--iface", "wlan9"])
    assert args.iface == "wlan9"


def test_no_args_without_tty_is_a_clear_error(monkeypatch, capsys) -> None:
    from atwa_nh import cli

    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    assert cli.main([]) == 2
    assert "no command given" in capsys.readouterr().err


def test_injection_test_handler_reports_unverified_result(monkeypatch, capsys) -> None:
    from atwa_nh.cli import build_parser
    from atwa_nh.commands import active as command
    from atwa_nh.models import InjectionTestResult
    from atwa_nh.radio import Capability

    cap = Capability("wlan1", "phy1", {"monitor"}, {2}, True)
    monkeypatch.setattr(command, "resolve_capability", lambda args: cap)
    monkeypatch.setattr(
        command,
        "run_injection_test",
        lambda *a, **k: InjectionTestResult(sent=3, replies=2, evidence="2 AP(s) answered"),
    )
    args = build_parser().parse_args(["injection-test", "--count", "3"])
    assert command.injection_test(args) == 0
    output = capsys.readouterr()
    assert "2/3 probe(s) answered" in output.out
    assert "answered" in output.out
