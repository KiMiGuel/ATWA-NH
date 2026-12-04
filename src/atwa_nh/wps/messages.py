"""WSC attribute TLV codec and message-type constants.

WSC attributes are big-endian TLVs: id(2) || length(2) || value. This module
encodes/decodes them and reads the Message Type attribute (0x1022 — the
scaffold's 0x104A was wrong). Decoding is strict: a truncated or
length-overrunning buffer raises :class:`WPSProtocolError` rather than
crashing or silently mis-parsing (Review Focus #1).

Attribute IDs below are the WSC spec values the scaffold had wrong or
missing; the full set is added as the state machine needs them.
"""

from __future__ import annotations

import struct

# --- Attribute IDs (WSC spec) ---------------------------------------------
ATTR_AUTHENTICATOR = 0x1005
ATTR_CONFIG_ERROR = 0x1009
ATTR_ENCR_SETTINGS = 0x1018
ATTR_E_HASH1 = 0x1014
ATTR_E_HASH2 = 0x1015
ATTR_E_SNONCE1 = 0x1016
ATTR_E_SNONCE2 = 0x1017
ATTR_ENROLLEE_NONCE = 0x101A
ATTR_KEY_WRAP_AUTH = 0x101E
ATTR_MAC_ADDR = 0x1020
ATTR_MESSAGE_TYPE = 0x1022
ATTR_PUBLIC_KEY = 0x1032
ATTR_REGISTRAR_NONCE = 0x101C
ATTR_R_HASH1 = 0x103D
ATTR_R_HASH2 = 0x103E
ATTR_R_SNONCE1 = 0x103F
ATTR_R_SNONCE2 = 0x1040
ATTR_NETWORK_KEY = 0x1027
ATTR_SSID = 0x1045
ATTR_VERSION = 0x104A
ATTR_WPS_STATE = 0x1044
ATTR_AP_SETUP_LOCKED = 0x1057

# --- Message type values (value of ATTR_MESSAGE_TYPE) ---------------------
M1 = 0x04
M2 = 0x05
M3 = 0x07
M4 = 0x08
M5 = 0x09
M6 = 0x0A
M7 = 0x0B
M8 = 0x0C
WSC_ACK = 0x0D
WSC_NACK = 0x0E
WSC_DONE = 0x0F


class WPSProtocolError(ValueError):
    """Raised when a WSC attribute buffer is malformed or truncated."""


def encode_attrs(attrs: list[tuple[int, bytes]]) -> bytes:
    """Encode (id, value) pairs as concatenated big-endian TLVs."""
    out = bytearray()
    for attr_id, value in attrs:
        out += struct.pack("!HH", attr_id, len(value)) + value
    return bytes(out)


def decode_attrs(buf: bytes) -> dict[int, bytes]:
    """Decode a TLV buffer to {id: value}; raise WPSProtocolError if malformed.

    Duplicate IDs keep the last occurrence.
    """
    out: dict[int, bytes] = {}
    pos = 0
    n = len(buf)
    while pos < n:
        if pos + 4 > n:
            raise WPSProtocolError(f"dangling partial TLV header at offset {pos}")
        attr_id, length = struct.unpack_from("!HH", buf, pos)
        pos += 4
        if pos + length > n:
            raise WPSProtocolError(
                f"attribute 0x{attr_id:04x} length {length} overruns buffer"
            )
        out[attr_id] = buf[pos : pos + length]
        pos += length
    return out


def message_type(buf: bytes) -> int | None:
    """Return the Message Type value (attr 0x1022), or None if absent/malformed."""
    try:
        attrs = decode_attrs(buf)
    except WPSProtocolError:
        return None
    value = attrs.get(ATTR_MESSAGE_TYPE)
    if not value:
        return None
    return value[0]
