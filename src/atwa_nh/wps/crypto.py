"""WSC (Wi-Fi Simple Configuration) crypto core.

Everything the WPS external-registrar exchange needs, in pure Python:

- Diffie-Hellman over RFC 3526 MODP group 5 (1536-bit), generator 2.
- The WSC KDF (HMAC-SHA256), byte layout per hostapd ``wps_kdf``:
  ``HMAC-SHA256(key, i_be32 || label || total_bits_be32)`` concatenated.
- AuthKey / KeyWrapKey / EMSK derivation from the DH shared secret.
- PSK halves and E-Hash / R-Hash authenticators.
- Encrypted Settings (AES-128-CBC + WSC KeyWrap authenticator).

AES comes from the vendored :mod:`atwa_nh.wps._aes`. SHA-256 and HMAC come
from the stdlib; DH is :func:`pow`. No third-party, no native build.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import os

from ._aes import aes128_cbc_decrypt, aes128_cbc_encrypt

# RFC 3526 MODP group 5 (1536-bit).
DH_PRIME = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF",
    16,
)
DH_GENERATOR = 2

_DH_LEN = 192  # 1536 bits
_KDF_LABEL = b"Wi-Fi Easy and Secure Key Derivation"
_KWA_ATTR_ID = 0x101E  # WSC Key Wrap Authenticator
_AES_BLOCK = 16


def dh_keypair() -> tuple[int, bytes]:
    """Return (private int, 192-byte big-endian public key)."""
    private = int.from_bytes(os.urandom(_DH_LEN), "big") % (DH_PRIME - 2) + 2
    public = pow(DH_GENERATOR, private, DH_PRIME)
    return private, public.to_bytes(_DH_LEN, "big")


def dh_shared_secret(private: int, peer_public: bytes) -> bytes:
    """Return the 192-byte big-endian DH shared secret g^(ab) mod p."""
    peer = int.from_bytes(peer_public, "big")
    shared = pow(peer, private, DH_PRIME)
    return shared.to_bytes(_DH_LEN, "big")


def kdf(key: bytes, label: bytes, total_bits: int) -> bytes:
    """WSC KDF: HMAC-SHA256(key, i_be32 || label || total_bits_be32)."""
    total_bytes = total_bits // 8
    iters = math.ceil(total_bytes / 32)
    out = bytearray()
    for i in range(1, iters + 1):
        data = i.to_bytes(4, "big") + label + total_bits.to_bytes(4, "big")
        out += hmac.new(key, data, hashlib.sha256).digest()
    return bytes(out[:total_bytes])


def derive_keys(
    dhkey_secret: bytes,
    n_enrollee: bytes,
    enrollee_mac: bytes,
    n_registrar: bytes,
) -> tuple[bytes, bytes, bytes]:
    """Derive (AuthKey[32], KeyWrapKey[16], EMSK[32]).

    DHKey = SHA-256(shared secret); KDK = HMAC-DHKey(N1 || MAC || N2);
    keys = KDF(KDK, label, 640) split 256/128/256 bits.
    """
    dhkey = hashlib.sha256(dhkey_secret).digest()
    kdk = hmac.new(dhkey, n_enrollee + enrollee_mac + n_registrar, hashlib.sha256).digest()
    keys = kdf(kdk, _KDF_LABEL, 640)
    return keys[0:32], keys[32:48], keys[48:80]


def authenticator(authkey: bytes, *chunks: bytes) -> bytes:
    """WSC Authenticator: first 64 bits of HMAC-AuthKey over the given chunks.

    For message M(n) the chunks are the previous message and the current
    message (without its own Authenticator attribute), per WSC.
    """
    return hmac.new(authkey, b"".join(chunks), hashlib.sha256).digest()[:8]


def psk_halves(authkey: bytes, pin: str) -> tuple[bytes, bytes]:
    """Return (PSK1, PSK2): first 128 bits of HMAC-AuthKey over each PIN half."""
    half = len(pin) // 2
    first, second = pin[:half].encode("ascii"), pin[half:].encode("ascii")
    psk1 = hmac.new(authkey, first, hashlib.sha256).digest()[:16]
    psk2 = hmac.new(authkey, second, hashlib.sha256).digest()[:16]
    return psk1, psk2


def e_or_r_hash(
    authkey: bytes, snonce: bytes, psk: bytes, pk_enrollee: bytes, pk_registrar: bytes
) -> bytes:
    """HMAC-AuthKey(snonce || psk || PKE || PKR) — the E-Hash / R-Hash construction."""
    return hmac.new(
        authkey, snonce + psk + pk_enrollee + pk_registrar, hashlib.sha256
    ).digest()


def _pad(data: bytes) -> bytes:
    pad = _AES_BLOCK - (len(data) % _AES_BLOCK)
    return data + bytes([pad]) * pad


def _unpad(data: bytes) -> bytes:
    if not data or len(data) % _AES_BLOCK != 0:
        raise ValueError("encrypted settings not block-aligned")
    pad = data[-1]
    if pad < 1 or pad > _AES_BLOCK or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad padding in encrypted settings")
    return data[:-pad]


def encrypt_settings(keywrapkey: bytes, authkey: bytes, plaintext: bytes) -> bytes:
    """Encrypt WSC settings: IV(16) || AES-128-CBC(pad(plaintext || KWA attr)).

    The Key Wrap Authenticator attribute (0x101E, 8-byte value) carries the
    first 64 bits of HMAC-AuthKey(plaintext), appended before encryption.
    """
    auth = hmac.new(authkey, plaintext, hashlib.sha256).digest()[:8]
    kwa_attr = _KWA_ATTR_ID.to_bytes(2, "big") + (8).to_bytes(2, "big") + auth
    iv = os.urandom(_AES_BLOCK)
    body = aes128_cbc_encrypt(keywrapkey, iv, _pad(plaintext + kwa_attr))
    return iv + body


def decrypt_settings(keywrapkey: bytes, authkey: bytes, blob: bytes) -> bytes:
    """Decrypt and verify WSC settings; return the plaintext (KWA stripped)."""
    if len(blob) < _AES_BLOCK * 2:
        raise ValueError("encrypted settings too short")
    iv, body = blob[:_AES_BLOCK], blob[_AES_BLOCK:]
    data = _unpad(aes128_cbc_decrypt(keywrapkey, iv, body))
    if len(data) < 12:
        raise ValueError("encrypted settings missing key wrap authenticator")
    plaintext, kwa_attr = data[:-12], data[-12:]
    attr_id = int.from_bytes(kwa_attr[:2], "big")
    attr_len = int.from_bytes(kwa_attr[2:4], "big")
    if attr_id != _KWA_ATTR_ID or attr_len != 8:
        raise ValueError("malformed key wrap authenticator attribute")
    expected = hmac.new(authkey, plaintext, hashlib.sha256).digest()[:8]
    if not hmac.compare_digest(expected, kwa_attr[4:]):
        raise ValueError("key wrap authenticator mismatch")
    return plaintext
