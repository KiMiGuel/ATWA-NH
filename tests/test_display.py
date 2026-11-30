from atwa_nh.models import AccessPoint


def _ap(ssid="Home", bssid="aa:bb:cc:dd:ee:01", channel=6, security="WPA2", signal=-42):
    return AccessPoint(
        bssid=bssid,
        ssid=ssid,
        channel=channel,
        security=security,
        signal=signal,
    )


def test_ap_table_draws_bordered_header_and_rows() -> None:
    from atwa_nh.display import ap_table

    lines = ap_table([_ap()], width=80)

    assert lines[0].startswith("┌")
    assert "BSSID" in lines[1] and "SSID" in lines[1] and "SIGNAL" in lines[1]
    assert lines[2].startswith("├")
    assert lines[-1].startswith("└")
    assert len(lines) == 5  # top, header, separator, one row, bottom
    assert any("Home" in line and "-42 dBm" in line for line in lines)


def test_ap_table_fits_narrow_wide_terminals_and_truncates() -> None:
    from atwa_nh.display import ap_table

    aps = [_ap(ssid="X" * 80), _ap(ssid="Indepentester-666", bssid="aa:bb:cc:dd:ee:02")]

    for width in (40, 60, 80, 120):
        lines = ap_table(aps, width=width)
        assert len(lines) == len(aps) + 4
        assert all(len(line) <= width for line in lines)
        assert all("\t" not in line for line in lines)
        assert any("…" in line for line in lines)


def test_ap_table_numbers_rows_from_start() -> None:
    from atwa_nh.display import ap_table

    lines = ap_table([_ap(ssid="First"), _ap(ssid="Second")], width=80, start=5)

    assert any("5)" in line and "First" in line for line in lines)
    assert any("6)" in line and "Second" in line for line in lines)


def test_ap_table_handles_missing_fields() -> None:
    from atwa_nh.display import ap_table

    lines = ap_table([_ap(ssid=None, channel=None, security=None, signal=None)], width=80)

    assert any("<hidden>" in line for line in lines)
    assert all("-" in line for line in lines[3:4])
