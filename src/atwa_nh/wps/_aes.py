"""Vendored pure-Python AES-128-CBC (FIPS-197).

No native build, no third-party dependency: this is the one piece of WSC
crypto the stdlib does not provide, and ``cryptography`` / ``pycryptodome``
do not install cleanly on NetHunter Android ARM. AES here only ever touches
~16-byte WSC payloads, so pure-Python speed is irrelevant.

Public surface:
    aes128_cbc_encrypt(key, iv, plaintext) -> bytes
    aes128_cbc_decrypt(key, iv, ciphertext) -> bytes

Both operate on block-aligned data (no padding applied here; WSC padding
lives in wps.crypto).
"""

from __future__ import annotations

# --- S-box and inverse S-box (FIPS-197 Figure 7 / Figure 14) --------------

_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)
_INV_SBOX = bytearray(256)
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i
_INV_SBOX = bytes(_INV_SBOX)

_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)

_BLOCK = 16
_KEY_LEN = 16


def _xtime(a: int) -> int:
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def _mul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8)."""
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        b >>= 1
        a = _xtime(a)
    return result & 0xFF


def _expand_key(key: bytes) -> list[list[int]]:
    """Return 11 round keys, each a list of 16 bytes (AES-128)."""
    words: list[list[int]] = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(words[i - 1])
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]  # RotWord
            temp = [_SBOX[b] for b in temp]  # SubWord
            temp[0] ^= _RCON[i // 4 - 1]
        words.append([words[i - 4][j] ^ temp[j] for j in range(4)])
    round_keys: list[list[int]] = []
    for r in range(11):
        rk: list[int] = []
        for w in range(4):
            rk.extend(words[r * 4 + w])
        round_keys.append(rk)
    return round_keys


def _add_round_key(state: list[int], rk: list[int]) -> None:
    for i in range(16):
        state[i] ^= rk[i]


def _sub_bytes(state: list[int], box: bytes) -> None:
    for i in range(16):
        state[i] = box[state[i]]


# State is column-major per AES: byte index = row + 4*col.


def _shift_rows(state: list[int]) -> None:
    for row in range(1, 4):
        vals = [state[row + 4 * col] for col in range(4)]
        vals = vals[row:] + vals[:row]
        for col in range(4):
            state[row + 4 * col] = vals[col]


def _inv_shift_rows(state: list[int]) -> None:
    for row in range(1, 4):
        vals = [state[row + 4 * col] for col in range(4)]
        vals = vals[-row:] + vals[:-row]
        for col in range(4):
            state[row + 4 * col] = vals[col]


def _mix_columns(state: list[int]) -> None:
    for col in range(4):
        i = 4 * col
        a0, a1, a2, a3 = state[i], state[i + 1], state[i + 2], state[i + 3]
        state[i] = _mul(a0, 2) ^ _mul(a1, 3) ^ a2 ^ a3
        state[i + 1] = a0 ^ _mul(a1, 2) ^ _mul(a2, 3) ^ a3
        state[i + 2] = a0 ^ a1 ^ _mul(a2, 2) ^ _mul(a3, 3)
        state[i + 3] = _mul(a0, 3) ^ a1 ^ a2 ^ _mul(a3, 2)


def _inv_mix_columns(state: list[int]) -> None:
    for col in range(4):
        i = 4 * col
        a0, a1, a2, a3 = state[i], state[i + 1], state[i + 2], state[i + 3]
        state[i] = _mul(a0, 14) ^ _mul(a1, 11) ^ _mul(a2, 13) ^ _mul(a3, 9)
        state[i + 1] = _mul(a0, 9) ^ _mul(a1, 14) ^ _mul(a2, 11) ^ _mul(a3, 13)
        state[i + 2] = _mul(a0, 13) ^ _mul(a1, 9) ^ _mul(a2, 14) ^ _mul(a3, 11)
        state[i + 3] = _mul(a0, 11) ^ _mul(a1, 13) ^ _mul(a2, 9) ^ _mul(a3, 14)


def _encrypt_block(block: bytes, round_keys: list[list[int]]) -> bytes:
    state = list(block)
    _add_round_key(state, round_keys[0])
    for r in range(1, 10):
        _sub_bytes(state, _SBOX)
        _shift_rows(state)
        _mix_columns(state)
        _add_round_key(state, round_keys[r])
    _sub_bytes(state, _SBOX)
    _shift_rows(state)
    _add_round_key(state, round_keys[10])
    return bytes(state)


def _decrypt_block(block: bytes, round_keys: list[list[int]]) -> bytes:
    state = list(block)
    _add_round_key(state, round_keys[10])
    for r in range(9, 0, -1):
        _inv_shift_rows(state)
        _sub_bytes(state, _INV_SBOX)
        _add_round_key(state, round_keys[r])
        _inv_mix_columns(state)
    _inv_shift_rows(state)
    _sub_bytes(state, _INV_SBOX)
    _add_round_key(state, round_keys[0])
    return bytes(state)


def _check(key: bytes, iv: bytes, data: bytes) -> None:
    if len(key) != _KEY_LEN:
        raise ValueError(f"AES-128 key must be 16 bytes, got {len(key)}")
    if len(iv) != _BLOCK:
        raise ValueError(f"IV must be 16 bytes, got {len(iv)}")
    if len(data) % _BLOCK != 0:
        raise ValueError(f"data must be a multiple of 16 bytes, got {len(data)}")


def aes128_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """AES-128-CBC encrypt block-aligned *plaintext*."""
    _check(key, iv, plaintext)
    round_keys = _expand_key(key)
    prev = iv
    out = bytearray()
    for off in range(0, len(plaintext), _BLOCK):
        block = bytes(
            p ^ c for p, c in zip(plaintext[off : off + _BLOCK], prev, strict=True)
        )
        enc = _encrypt_block(block, round_keys)
        out += enc
        prev = enc
    return bytes(out)


def aes128_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """AES-128-CBC decrypt block-aligned *ciphertext*."""
    _check(key, iv, ciphertext)
    round_keys = _expand_key(key)
    prev = iv
    out = bytearray()
    for off in range(0, len(ciphertext), _BLOCK):
        block = ciphertext[off : off + _BLOCK]
        dec = _decrypt_block(block, round_keys)
        out += bytes(d ^ c for d, c in zip(dec, prev, strict=True))
        prev = block
    return bytes(out)
