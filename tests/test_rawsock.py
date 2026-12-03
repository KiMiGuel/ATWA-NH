import socket

import pytest


def test_protocol_constant_matches_socket_byte_order() -> None:
    from atwa_nh import rawsock

    assert rawsock._PROTO_ALL == socket.htons(rawsock.ETH_P_ALL)


def test_open_socket_uses_af_packet_raw_socket(monkeypatch) -> None:
    from atwa_nh import rawsock

    captured: dict[str, tuple] = {}

    class FakeSocket:
        def __init__(self, *args):
            captured["args"] = args

    monkeypatch.setattr(rawsock.socket, "socket", lambda *args: FakeSocket(*args))
    rawsock._open_socket()
    assert captured["args"] == (
        socket.AF_PACKET,
        socket.SOCK_RAW,
        socket.htons(rawsock.ETH_P_ALL),
    )


def test_sniff_frames_forwards_raw_bytes_and_closes(monkeypatch) -> None:
    from atwa_nh import rawsock

    class FakeSocket:
        def __init__(self):
            self.bound = None
            self.frames = [b"radiotap+beacon", b"radiotap+eapol"]
            self.closed = False

        def bind(self, addr):
            self.bound = addr

        def recv(self, size):
            return self.frames.pop(0) if self.frames else b""

        def close(self):
            self.closed = True

    sock = FakeSocket()
    monkeypatch.setattr(rawsock, "_open_socket", lambda: sock)
    polls = [0]

    def fake_select(*args):
        polls[0] += 1
        return ([sock], [], []) if polls[0] <= 2 else ([], [], [])

    monkeypatch.setattr(rawsock.select, "select", fake_select)

    seen: list[bytes] = []
    rawsock.sniff_frames("wlan1", seen.append, 0.05)

    assert seen == [b"radiotap+beacon", b"radiotap+eapol"]
    assert sock.bound == ("wlan1", rawsock.ETH_P_ALL)
    assert sock.closed is True


def test_sniff_frames_wraps_bind_failure_and_closes(monkeypatch) -> None:
    from atwa_nh import rawsock

    class FakeSocket:
        def __init__(self):
            self.closed = False

        def bind(self, addr):
            raise OSError("no such device")

        def close(self):
            self.closed = True

    sock = FakeSocket()
    monkeypatch.setattr(rawsock, "_open_socket", lambda: sock)
    with pytest.raises(rawsock.CaptureSocketError):
        rawsock.sniff_frames("wlan9", lambda frame: None, 1.0)
    assert sock.closed is True


def test_sniff_frames_closes_socket_when_callback_raises(monkeypatch) -> None:
    from atwa_nh import rawsock

    class FakeSocket:
        def __init__(self):
            self.closed = False

        def bind(self, addr):
            pass

        def recv(self, size):
            return b"frame"

        def close(self):
            self.closed = True

    sock = FakeSocket()
    monkeypatch.setattr(rawsock, "_open_socket", lambda: sock)
    monkeypatch.setattr(
        rawsock.select, "select", lambda *args: ([sock], [], [])
    )

    def boom(frame: bytes) -> None:
        raise ValueError("bad frame")

    with pytest.raises(ValueError):
        rawsock.sniff_frames("wlan1", boom, 1.0)
    assert sock.closed is True


def test_sniff_frames_stops_without_reading_when_stop_is_set(monkeypatch) -> None:
    from atwa_nh import rawsock

    class FakeSocket:
        def bind(self, addr):
            pass

        def recv(self, size):
            raise AssertionError("recv should not be called when stopped")

        def close(self):
            pass

    sock = FakeSocket()
    sock.closed = False
    original_close = sock.close

    def close():
        sock.closed = True
        original_close()

    sock.close = close
    monkeypatch.setattr(rawsock, "_open_socket", lambda: sock)
    monkeypatch.setattr(
        rawsock.select, "select", lambda *args: pytest.fail("select should not run")
    )
    rawsock.sniff_frames("wlan1", lambda frame: None, 5.0, stop=lambda: True)
    assert sock.closed is True


def test_send_frame_binds_and_sends_exact_bytes(monkeypatch) -> None:
    from atwa_nh import rawsock

    class FakeSocket:
        def __init__(self):
            self.bound = None
            self.sent = None
            self.closed = False

        def bind(self, addr):
            self.bound = addr

        def sendall(self, frame):
            self.sent = frame

        def close(self):
            self.closed = True

    sock = FakeSocket()
    monkeypatch.setattr(rawsock, "_open_socket", lambda: sock)
    frame = b"\xc0\x00\x00\x00" + b"\x11" * 6
    rawsock.send_frame("wlan1", frame)
    assert sock.bound == ("wlan1", rawsock.ETH_P_ALL)
    assert sock.sent == frame
    assert sock.closed is True


def test_send_frame_wraps_injection_failure(monkeypatch) -> None:
    from atwa_nh import rawsock

    class FakeSocket:
        def bind(self, addr):
            pass

        def sendall(self, frame):
            raise OSError("operation not permitted")

        def close(self):
            pass

    monkeypatch.setattr(rawsock, "_open_socket", lambda: FakeSocket())
    with pytest.raises(rawsock.CaptureSocketError):
        rawsock.send_frame("wlan1", b"\xc0\x00")


def test_scan_sniffing_routes_through_rawsock(monkeypatch) -> None:
    from atwa_nh import rawsock, scan

    seen: dict[str, object] = {}
    monkeypatch.setattr(
        rawsock,
        "sniff_frames",
        lambda iface, on_frame, duration, stop=None: seen.update(iface=iface, duration=duration),
    )
    scan._sniff_frames("wlan1", lambda frame: None, 2.0)
    assert seen == {"iface": "wlan1", "duration": 2.0}


def test_deauth_injection_routes_through_rawsock(monkeypatch) -> None:
    from atwa_nh import capture, rawsock

    seen: dict[str, object] = {}
    monkeypatch.setattr(
        rawsock,
        "send_frame",
        lambda iface, frame: seen.update(iface=iface, frame=frame),
    )
    capture._send_frame("wlan1", b"\xc0\x00")
    assert seen == {"iface": "wlan1", "frame": b"\xc0\x00"}
