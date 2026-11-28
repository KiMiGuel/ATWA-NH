import io
import types


def _cap(iface: str):
    from atwa_nh.radio import Capability

    return Capability(iface, "phy1", {"monitor"}, {2}, True, "monitor")


def _inputs(*values: str):
    pending = iter(values)

    def read(prompt: str = "") -> str:
        try:
            return next(pending)
        except StopIteration:
            raise EOFError

    return read


def test_theme_uses_atwa_ng_palette_and_respects_no_color(monkeypatch) -> None:
    from atwa_nh import theme

    assert theme.style("hi", "fg", enabled=True) == "\x1b[38;2;51;187;255mhi\x1b[0m"
    assert theme.style("hi", "fg", enabled=False) == "hi"
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert theme.color_enabled(io.StringIO()) is False
    monkeypatch.setenv("NO_COLOR", "1")
    assert theme.color_enabled(io.StringIO()) is False


def test_menu_renders_numbered_options_with_palette(monkeypatch) -> None:
    from atwa_nh import menu

    monkeypatch.setattr(menu, "detect_iface", lambda preferred: _cap("wlan1"))
    out = io.StringIO()
    assert menu.run_menu(input_fn=_inputs("0"), output=out, color=True) == 0
    text = out.getvalue()
    assert "1)" in text and "7)" in text and "0)" in text
    assert "Scan access points" in text
    assert "\x1b[38;2;51;187;255m" in text


def test_menu_renders_plain_text_when_color_disabled(monkeypatch) -> None:
    from atwa_nh import menu

    monkeypatch.setattr(menu, "detect_iface", lambda preferred: _cap("wlan1"))
    out = io.StringIO()
    menu.run_menu(input_fn=_inputs("0"), output=out, color=False)
    assert "\x1b[" not in out.getvalue()


def test_menu_dispatches_selected_command_with_defaults(monkeypatch) -> None:
    from atwa_nh import menu

    monkeypatch.setattr(menu, "detect_iface", lambda preferred: _cap("wlan9"))
    seen: list[list[str]] = []
    monkeypatch.setattr(menu.cli, "main", lambda argv: seen.append(argv) or 0)
    out = io.StringIO()
    menu.run_menu(input_fn=_inputs("3", "", "", "", "0"), output=out, color=False)
    assert seen == [["handshake", "--iface", "wlan9", "--duration", "10.0"]]


def test_menu_collects_deauth_arguments(monkeypatch) -> None:
    from atwa_nh import menu

    monkeypatch.setattr(menu, "detect_iface", lambda preferred: _cap("wlan1"))
    seen: list[list[str]] = []
    monkeypatch.setattr(menu.cli, "main", lambda argv: seen.append(argv) or 0)
    out = io.StringIO()
    menu.run_menu(
        input_fn=_inputs(
            "6", "", "aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66", "", "", "0"
        ),
        output=out,
        color=False,
    )
    assert seen == [
        [
            "deauth",
            "--iface",
            "wlan1",
            "--bssid",
            "aa:bb:cc:dd:ee:ff",
            "--client",
            "11:22:33:44:55:66",
            "--count",
            "1",
        ]
    ]


def test_menu_rejects_invalid_selection(monkeypatch) -> None:
    from atwa_nh import menu

    monkeypatch.setattr(menu, "detect_iface", lambda preferred: _cap("wlan1"))
    out = io.StringIO()
    menu.run_menu(input_fn=_inputs("99", "0"), output=out, color=False)
    assert "Invalid selection" in out.getvalue()


def test_menu_eof_exits_cleanly(monkeypatch) -> None:
    from atwa_nh import menu

    monkeypatch.setattr(menu, "detect_iface", lambda preferred: _cap("wlan1"))
    out = io.StringIO()
    assert menu.run_menu(input_fn=_inputs(), output=out, color=False) == 0


def test_cli_opens_menu_only_when_no_args_and_tty(monkeypatch) -> None:
    from atwa_nh import cli

    called: list[object] = []
    monkeypatch.setattr("atwa_nh.menu.run_menu", lambda: called.append(True) or 7)
    fake_sys = types.SimpleNamespace(
        argv=["atwa-nh"],
        stdin=types.SimpleNamespace(isatty=lambda: True),
        stderr=io.StringIO(),
    )
    monkeypatch.setattr(cli, "sys", fake_sys)
    assert cli.main() == 7
    assert called == [True]
