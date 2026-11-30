import io
import subprocess
import types


def _cap(iface: str, modes=None, can_inject: bool = True, bands=None, current_mode: str = "managed"):
    from atwa_nh.radio import Capability

    return Capability(
        iface,
        "phy1",
        modes if modes is not None else {"monitor"},
        bands if bands is not None else {2},
        can_inject,
        current_mode,
    )


def _inputs(*values: str):
    pending = iter(values)

    def read(prompt: str = "") -> str:
        try:
            return next(pending)
        except StopIteration:
            raise EOFError

    return read


def _device(monkeypatch, caps) -> None:
    """Mock the interface chooser's hardware calls."""
    from atwa_nh import menu

    monkeypatch.setattr(menu, "list_interfaces", lambda allow_sta=False: list(caps))
    monkeypatch.setattr(menu, "set_monitor", lambda cap: None)


def test_style_supports_bold_and_dim() -> None:
    from atwa_nh import theme

    assert (
        theme.style("Title", "accent", enabled=True, bold=True)
        == "\x1b[1m\x1b[38;2;0;229;255mTitle\x1b[0m"
    )
    assert (
        theme.style("dim", "border_dim", enabled=True, dim=True)
        == "\x1b[2m\x1b[38;2;92;122;148mdim\x1b[0m"
    )


def test_theme_uses_atwa_ng_palette_and_respects_no_color(monkeypatch) -> None:
    from atwa_nh import theme

    assert theme.style("hi", "fg", enabled=True) == "\x1b[38;2;51;187;255mhi\x1b[0m"
    assert theme.style("hi", "fg", enabled=False) == "hi"
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert theme.color_enabled(io.StringIO()) is False
    monkeypatch.setenv("NO_COLOR", "1")
    assert theme.color_enabled(io.StringIO()) is False


def test_menu_starts_with_interface_chooser(monkeypatch) -> None:
    from atwa_nh import menu

    _device(monkeypatch, [_cap("wlan1")])
    out = io.StringIO()
    assert menu.run_menu(input_fn=_inputs("1", "0"), output=out, color=True) == 0
    text = out.getvalue()
    assert "interface selection" in text
    assert "wlan1" in text and "monitor" in text
    assert "1)" in text and "7)" in text and "0)" in text
    assert "Scan and choose a target" in text
    assert "Find WPS networks" in text
    assert "\x1b[38;2;51;187;255m" in text
    assert "\x1b[1m" in text


def test_menu_labels_distinguish_interactive_scans(monkeypatch) -> None:
    from atwa_nh import menu

    _device(monkeypatch, [_cap("wlan1")])
    out = io.StringIO()
    menu.run_menu(input_fn=_inputs("1", "0"), output=out, color=False)
    text = out.getvalue()
    assert "Scan and choose a target" in text
    assert "Find WPS networks" in text


def test_menu_renders_plain_text_when_color_disabled(monkeypatch) -> None:
    from atwa_nh import menu

    _device(monkeypatch, [_cap("wlan1")])
    out = io.StringIO()
    menu.run_menu(input_fn=_inputs("1", "0"), output=out, color=False)
    assert "\x1b[" not in out.getvalue()


def test_menu_dispatches_selected_command_with_chosen_iface(monkeypatch) -> None:
    from atwa_nh import menu

    _device(monkeypatch, [_cap("wlan9")])
    seen: list[list[str]] = []
    monkeypatch.setattr(menu.cli, "main", lambda argv: seen.append(argv) or 0)
    out = io.StringIO()
    menu.run_menu(input_fn=_inputs("1", "3", "", "", "0"), output=out, color=False)
    assert seen == [["handshake", "--iface", "wlan9", "--duration", "5.0"]]
    assert "iface [" not in out.getvalue()


def test_menu_collects_deauth_arguments(monkeypatch) -> None:
    from atwa_nh import menu

    _device(monkeypatch, [_cap("wlan1")])
    seen: list[list[str]] = []
    monkeypatch.setattr(menu.cli, "main", lambda argv: seen.append(argv) or 0)
    out = io.StringIO()
    menu.run_menu(
        input_fn=_inputs(
            "1", "6", "aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66", "", "", "0"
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


def test_menu_collects_handshake_trigger_when_target_set() -> None:
    from atwa_nh import menu
    from atwa_nh.models import AccessPoint

    target = AccessPoint(bssid="aa:bb:cc:dd:ee:01", ssid="Home", channel=6)
    argv = menu._collect(
        "handshake",
        _inputs("y", "11:22:33:44:55:66", "5"),
        io.StringIO(),
        color=False,
        iface="wlan1",
        target=target,
    )

    assert argv is not None
    assert "--bssid" in argv and "aa:bb:cc:dd:ee:01" in argv
    assert "--client" in argv and "11:22:33:44:55:66" in argv
    assert "--duration" in argv and "5" in argv


def test_menu_handshake_stays_passive_when_trigger_declined() -> None:
    from atwa_nh import menu
    from atwa_nh.models import AccessPoint

    target = AccessPoint(bssid="aa:bb:cc:dd:ee:01", ssid="Home", channel=6)
    argv = menu._collect(
        "handshake", _inputs("n", "5"), io.StringIO(), color=False,
        iface="wlan1", target=target,
    )

    assert argv is not None
    assert "--bssid" not in argv
    assert "--duration" in argv


def test_menu_rejects_invalid_selection(monkeypatch) -> None:
    from atwa_nh import menu

    _device(monkeypatch, [_cap("wlan1")])
    out = io.StringIO()
    menu.run_menu(input_fn=_inputs("1", "99", "0"), output=out, color=False)
    text = out.getvalue()
    assert "Invalid selection" in text
    assert "Choose 1-7, t, i, or 0." in text


def test_menu_target_line_truncates_to_terminal_width(monkeypatch) -> None:
    from atwa_nh import menu
    from atwa_nh.models import AccessPoint

    monkeypatch.setattr(
        "shutil.get_terminal_size",
        lambda *args: types.SimpleNamespace(columns=40, lines=24),
    )
    ap = AccessPoint(
        bssid="aa:bb:cc:dd:ee:ff",
        ssid="A" * 60,
        channel=6,
        security="WPA2",
        signal=-35,
    )
    out = io.StringIO()
    menu._render(out, color=False, target=ap)
    assert all(len(line) <= 40 for line in out.getvalue().splitlines())


def test_menu_verify_capture_omits_iface(monkeypatch) -> None:
    from atwa_nh import menu

    _device(monkeypatch, [_cap("wlan1")])
    seen: list[list[str]] = []
    monkeypatch.setattr(menu.cli, "main", lambda argv: seen.append(argv) or 0)
    out = io.StringIO()
    menu.run_menu(input_fn=_inputs("1", "7", "cap.pcap", "", "0"), output=out, color=False)
    assert seen == [["verify-capture", "--file", "cap.pcap"]]


def test_menu_eof_exits_cleanly(monkeypatch) -> None:
    from atwa_nh import menu

    _device(monkeypatch, [_cap("wlan1")])
    out = io.StringIO()
    assert menu.run_menu(input_fn=_inputs(), output=out, color=False) == 0


def test_interactive_scan_returns_chosen_target(monkeypatch) -> None:
    from atwa_nh import menu
    from atwa_nh.models import AccessPoint

    ap = AccessPoint(bssid="aa:bb:cc:dd:ee:01", ssid="Target", channel=6)
    monkeypatch.setattr(
        menu,
        "scan_monitor",
        lambda cap, duration, on_ap=None, hop=True, stop=None: on_ap(ap),
    )
    out = io.StringIO()
    selected = menu._interactive_scan(
        _inputs("", "1"), out, color=False, cap=_cap("wlan1", current_mode="monitor")
    )
    assert selected is ap
    assert "aa:bb:cc:dd:ee:01" in out.getvalue()
    assert "┌" in out.getvalue() and "└" in out.getvalue()
    assert any("1)" in line and "aa:bb:cc:dd:ee:01" in line for line in out.getvalue().splitlines())


def test_interactive_scan_lists_strongest_target_first(monkeypatch) -> None:
    from atwa_nh import menu
    from atwa_nh.models import AccessPoint

    weak = AccessPoint(bssid="aa:bb:cc:dd:ee:03", ssid="Weak", signal=-80, channel=1)
    strong = AccessPoint(bssid="aa:bb:cc:dd:ee:01", ssid="Strong", signal=-35, channel=6)

    def fake_scan(cap, duration, on_ap=None, hop=True, stop=None):
        on_ap(weak)
        on_ap(strong)

    monkeypatch.setattr(menu, "scan_monitor", fake_scan)
    out = io.StringIO()
    chosen = menu._interactive_scan(
        _inputs("", "1"), out, color=False, cap=_cap("wlan1", current_mode="monitor")
    )
    lines = [line for line in out.getvalue().splitlines() if "Strong" in line or "Weak" in line]
    assert lines and "Strong" in lines[0] and "-35 dBm" in lines[0]
    assert chosen is strong


def test_interactive_scan_redraws_live_in_signal_order(monkeypatch) -> None:
    from atwa_nh import menu
    from atwa_nh.models import AccessPoint

    class FakeTty(io.StringIO):
        def isatty(self):
            return True

    weak = AccessPoint(bssid="aa:bb:cc:dd:ee:03", ssid="Weak", signal=-80, channel=1)
    strong = AccessPoint(bssid="aa:bb:cc:dd:ee:01", ssid="Strong", signal=-35, channel=6)

    def fake_scan(cap, duration, on_ap=None, hop=True, stop=None):
        on_ap(weak)
        on_ap(strong)

    monkeypatch.setattr(menu, "scan_monitor", fake_scan)
    out = FakeTty()
    menu._interactive_scan(_inputs("", "1"), out, color=False, cap=_cap("wlan1", current_mode="monitor"))
    text = out.getvalue()
    assert "\x1b[2K" in text
    assert text.rfind("Strong") < text.rfind("Weak")


def test_interactive_scan_can_skip_target(monkeypatch) -> None:
    from atwa_nh import menu
    from atwa_nh.models import AccessPoint

    ap = AccessPoint(bssid="aa:bb:cc:dd:ee:01", ssid="Target", channel=6)
    monkeypatch.setattr(
        menu,
        "scan_monitor",
        lambda cap, duration, on_ap=None, hop=True, stop=None: on_ap(ap),
    )
    out = io.StringIO()
    selected = menu._interactive_scan(
        _inputs("", "q"), out, color=False, cap=_cap("wlan1", current_mode="monitor")
    )
    assert selected is None


def test_interactive_scan_reprompts_on_out_of_range_target(monkeypatch) -> None:
    from atwa_nh import menu
    from atwa_nh.models import AccessPoint

    first = AccessPoint(bssid="aa:bb:cc:dd:ee:01", ssid="First", channel=1)
    second = AccessPoint(bssid="aa:bb:cc:dd:ee:02", ssid="Second", channel=6)
    monkeypatch.setattr(
        menu,
        "scan_monitor",
        lambda cap, duration, on_ap=None, hop=True, stop=None: (on_ap(first), on_ap(second)),
    )
    out = io.StringIO()
    selected = menu._interactive_scan(
        _inputs("", "9", "2"), out, color=False, cap=_cap("wlan1", current_mode="monitor")
    )
    assert selected is second
    assert "Invalid target. Choose 1-2 or q to skip." in out.getvalue()


def test_menu_t_option_chooses_any_target_from_last_scan(monkeypatch) -> None:
    from atwa_nh import menu
    from atwa_nh.models import AccessPoint

    aps = [
        AccessPoint(bssid=f"aa:bb:cc:dd:ee:{i:02x}", ssid=f"Net-{i}", channel=i)
        for i in range(1, 13)
    ]
    _device(monkeypatch, [_cap("wlan1", current_mode="monitor")])
    monkeypatch.setattr(
        menu,
        "scan_monitor",
        lambda cap, duration, on_ap=None, hop=True, stop=None: [on_ap(ap) for ap in aps],
    )
    monkeypatch.setattr(menu, "set_channel", lambda cap, channel: None)
    monkeypatch.setattr(menu.cli, "main", lambda argv: 0)
    out = io.StringIO()
    menu.run_menu(
        input_fn=_inputs("1", "1", "", "11", "", "t", "3", "0"),
        output=out,
        color=False,
    )
    text = out.getvalue()
    assert "Net-11" in text
    assert "Target: Net-3 [aa:bb:cc:dd:ee:03]" in text


def test_menu_scan_target_prefills_deauth(monkeypatch) -> None:
    from atwa_nh import menu
    from atwa_nh.models import AccessPoint

    ap = AccessPoint(bssid="aa:bb:cc:dd:ee:01", ssid="Target", channel=6)
    _device(monkeypatch, [_cap("wlan1", current_mode="monitor")])
    monkeypatch.setattr(
        menu,
        "scan_monitor",
        lambda cap, duration, on_ap=None, hop=True, stop=None: on_ap(ap),
    )
    monkeypatch.setattr(menu, "set_channel", lambda cap, channel: None)
    seen: list[list[str]] = []
    monkeypatch.setattr(menu.cli, "main", lambda argv: seen.append(argv) or 0)
    out = io.StringIO()
    menu.run_menu(
        input_fn=_inputs(
            "1", "1", "", "1", "", "6", "", "11:22:33:44:55:66", "", "", "0"
        ),
        output=out,
        color=False,
    )
    assert seen
    argv = seen[0]
    assert argv[:3] == ["deauth", "--iface", "wlan1"]
    assert argv[argv.index("--bssid") + 1] == ap.bssid
    assert "Target: Target [aa:bb:cc:dd:ee:01]" in out.getvalue()


def test_menu_render_shows_no_target_before_scan(monkeypatch) -> None:
    from atwa_nh import menu

    _device(monkeypatch, [_cap("wlan1")])
    out = io.StringIO()
    menu.run_menu(input_fn=_inputs("1", "0"), output=out, color=False)
    assert "Target: none (scan to pick one)" in out.getvalue()


def test_menu_change_interface_option_reuses_new_selection(monkeypatch) -> None:
    from atwa_nh import menu

    listings = [[_cap("wlan1")], [_cap("wlan1"), _cap("wlan9")]]
    monkeypatch.setattr(
        menu, "list_interfaces", lambda allow_sta=False: list(listings.pop(0))
    )
    monkeypatch.setattr(menu, "set_monitor", lambda cap: None)
    seen: list[list[str]] = []
    monkeypatch.setattr(menu.cli, "main", lambda argv: seen.append(argv) or 0)
    out = io.StringIO()
    menu.run_menu(
        input_fn=_inputs("1", "i", "2", "3", "", "", "0"), output=out, color=False
    )
    assert seen == [["handshake", "--iface", "wlan9", "--duration", "5.0"]]
    assert "Change interface" in out.getvalue()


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


def test_chooser_sets_monitor_mode_on_selected_interface(monkeypatch) -> None:
    from atwa_nh import menu

    _device(monkeypatch, [_cap("wlan1")])
    calls: list[str] = []
    monkeypatch.setattr(menu, "set_monitor", lambda cap: calls.append(cap.iface))
    out = io.StringIO()
    selected = menu.select_interface(_inputs("1"), out, color=False)
    assert selected is not None
    assert selected.iface == "wlan1"
    assert selected.current_mode == "monitor"
    assert calls == ["wlan1"]
    assert "monitor mode" in out.getvalue()


def test_chooser_rejects_interface_without_monitor_mode(monkeypatch) -> None:
    from atwa_nh import menu

    caps = [_cap("wlan2", modes={"managed"}, can_inject=False), _cap("wlan1")]
    _device(monkeypatch, caps)
    out = io.StringIO()
    selected = menu.select_interface(_inputs("1", "2"), out, color=False)
    assert selected is not None and selected.iface == "wlan1"
    assert "does not support monitor mode" in out.getvalue()
    assert "no-monitor" in out.getvalue()


def test_chooser_toggle_include_sta_changes_listing(monkeypatch) -> None:
    from atwa_nh import menu

    seen: list[bool] = []

    def fake_list(allow_sta=False):
        seen.append(allow_sta)
        return [_cap("wlan1")] if not allow_sta else [_cap("wlan0"), _cap("wlan1")]

    monkeypatch.setattr(menu, "list_interfaces", fake_list)
    monkeypatch.setattr(menu, "set_monitor", lambda cap: None)
    out = io.StringIO()
    selected = menu.select_interface(_inputs("a", "1"), out, color=False)
    assert seen == [False, True]
    assert selected is not None and selected.iface == "wlan0"
    assert "wlan0" in out.getvalue()


def test_chooser_rescan_refreshes_list(monkeypatch) -> None:
    from atwa_nh import menu

    seen: list[bool] = []

    def fake_list(allow_sta=False):
        seen.append(allow_sta)
        return [_cap("wlan1")]

    monkeypatch.setattr(menu, "list_interfaces", fake_list)
    monkeypatch.setattr(menu, "set_monitor", lambda cap: None)
    out = io.StringIO()
    selected = menu.select_interface(_inputs("r", "1"), out, color=False)
    assert seen == [False, False]
    assert selected is not None and selected.iface == "wlan1"


def test_chooser_quit_returns_none(monkeypatch) -> None:
    from atwa_nh import menu

    _device(monkeypatch, [_cap("wlan1")])
    out = io.StringIO()
    assert menu.select_interface(_inputs("q"), out, color=False) is None


def test_chooser_handles_no_interfaces(monkeypatch) -> None:
    from atwa_nh import menu

    _device(monkeypatch, [])
    out = io.StringIO()
    assert menu.select_interface(_inputs("q"), out, color=False) is None
    assert "(none found)" in out.getvalue()


def test_chooser_reports_enumeration_failure(monkeypatch) -> None:
    from atwa_nh import menu

    def fail(allow_sta=False):
        raise menu.MissingDependenciesError("missing required binaries: iw")

    monkeypatch.setattr(menu, "list_interfaces", fail)
    out = io.StringIO()
    assert menu.select_interface(_inputs(), out, color=False) is None
    assert "cannot enumerate interfaces" in out.getvalue()


def test_chooser_retries_after_monitor_mode_failure(monkeypatch) -> None:
    from atwa_nh import menu

    _device(monkeypatch, [_cap("wlan1")])
    attempts: list[str] = []

    def flaky_set(cap):
        attempts.append(cap.iface)
        if len(attempts) == 1:
            raise subprocess.CalledProcessError(1, "iw")

    monkeypatch.setattr(menu, "set_monitor", flaky_set)
    out = io.StringIO()
    selected = menu.select_interface(_inputs("1", "1"), out, color=False)
    assert selected is not None and selected.iface == "wlan1"
    assert len(attempts) == 2
    assert "failed to set monitor mode" in out.getvalue()
