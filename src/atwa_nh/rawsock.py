"""Minimal raw 802.11 I/O built on the Python standard library.

No packet-construction library is used: frames arrive as raw bytes (radiotap
header included) and are decoded by :mod:`atwa_nh.radiotap` and
:mod:`atwa_nh.scan` with ``struct``/integer helpers. Injection sends the exact
bytes handed to :func:`send_frame`.
"""

from __future__ import annotations

import select
import socket
import struct
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager

# linux/if_arp.h: ETH_P_ALL, used when binding a raw packet socket.
ETH_P_ALL = 0x0003
# Convert to the byte order socket.socket() expects, with struct rather than a
# third-party helper.
_NETWORK_ORDER_U16 = struct.Struct("!H")
_HOST_ORDER_U16 = struct.Struct("=H")
_PROTO_ALL = _HOST_ORDER_U16.unpack(_NETWORK_ORDER_U16.pack(ETH_P_ALL))[0]
BUFFER_SIZE = 65535


class CaptureSocketError(OSError):
    """A raw packet socket could not be opened, bound, or used."""


def _open_socket() -> socket.socket:
    """Open a raw AF_PACKET socket that sees every Ethernet protocol."""
    return socket.socket(socket.AF_PACKET, socket.SOCK_RAW, _PROTO_ALL)


POLL_INTERVAL = 0.25


@contextmanager
def packet_socket(iface: str) -> Iterator[socket.socket]:
    """Yield one bound raw socket, closed even if the caller raises.

    Channel hopping reuses this single socket instead of reopening one per hop.
    """
    try:
        sock = _open_socket()
    except OSError as exc:
        raise CaptureSocketError(f"cannot open raw socket: {exc}") from exc
    try:
        try:
            sock.bind((iface, ETH_P_ALL))
        except OSError as exc:
            raise CaptureSocketError(f"cannot bind {iface}: {exc}") from exc
        yield sock
    finally:
        sock.close()


def read_frames(
    sock: socket.socket,
    duration: float,
    on_frame: Callable[[bytes], None],
    stop: Callable[[], bool] | None = None,
    poll_interval: float = POLL_INTERVAL,
) -> None:
    """Read frames from an already-bound socket for *duration* seconds."""
    deadline = time.monotonic() + max(float(duration), 0.0)
    while True:
        if stop is not None and stop():
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            ready, _, _ = select.select(
                [sock], [], [], min(remaining, poll_interval)
            )
        except InterruptedError:
            continue
        if not ready:
            continue
        try:
            frame = sock.recv(BUFFER_SIZE)
        except InterruptedError:
            continue
        if frame:
            on_frame(frame)


def sniff_frames(
    iface: str,
    on_frame: Callable[[bytes], None],
    duration: float,
    stop: Callable[[], bool] | None = None,
) -> None:
    """Read raw frames from *iface* for *duration* seconds.

    Each frame is passed to *on_frame* as bytes, radiotap header included. The
    socket is always closed, including when the callback raises. *stop* is
    polled between reads so a caller can end the capture early.
    """
    with packet_socket(iface) as sock:
        read_frames(sock, duration, on_frame, stop)


def send_frame(iface: str, frame: bytes) -> None:
    """Inject *frame* on *iface* byte-for-byte via a raw AF_PACKET socket."""
    with packet_socket(iface) as sock:
        try:
            sock.sendall(frame)
        except OSError as exc:
            raise CaptureSocketError(f"cannot inject on {iface}: {exc}") from exc
