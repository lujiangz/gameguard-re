"""NBS / TLV binary parser and AES-256-OFB IOCTL envelope helpers.

Wire format of an IOCTL envelope (dispatcher RVA 0xb9474):
    envelope_plaintext = message || SHA-256(message)
    ciphertext         = AES-256-OFB(key, IV=0)(envelope_plaintext)

Inner NBS / TLV layout of message (parser RVAs 0x445f4, 0x430fc, 0x43b90):
    [32 B SHA-256(payload[32:])]
    for type_id in 1..5:
        u32 count
        repeat count times:
            name\0 (UTF-8/ASCII)
            u32 type_id
            payload:
              type 1 -> u32
              type 2 -> u64
              type 3 -> NUL-terminated ASCII string
              type 4 -> NUL-terminated UTF-16LE string
              type 5 -> u64 length + raw bytes
"""
import hashlib
import struct

from Crypto.Cipher import AES

K0 = bytes.fromhex("552c976f67b70a32ddc5f407ec30a953054cbbd11a63a71d1a86a9f98144c3cd")
IOCTL_KEY = bytes.fromhex("f550cabbdb3165a4e848a5537ee4203dd10df86314bf7bd24ac79610a3b241cb")


def aes_ofb(data: bytes, key: bytes) -> bytes:
    return AES.new(key, AES.MODE_OFB, iv=b"\x00" * 16).decrypt(data)


def decrypt_envelope(ciphertext: bytes, key: bytes) -> bytes:
    """Decrypt outer envelope and verify trailing SHA-256 tag. Returns inner message."""
    pt = aes_ofb(ciphertext, key)
    if len(pt) < 32 or hashlib.sha256(pt[:-32]).digest() != pt[-32:]:
        raise ValueError("Envelope SHA-256 tag mismatch")
    return pt[:-32]


def verify_inner_nbs(message: bytes) -> bool:
    return len(message) >= 32 and hashlib.sha256(message[32:]).digest() == message[:32]


def parse_nbs(message: bytes):
    """Parse an NBS message (including leading 32-byte inner SHA-256). Returns list of (type_id, name, value)."""
    if not verify_inner_nbs(message):
        raise ValueError("Inner NBS SHA-256 mismatch")
    off = 32
    records = []
    for ti in range(1, 6):
        if off + 4 > len(message):
            raise ValueError(f"Truncated count for type {ti}")
        cnt = struct.unpack_from("<I", message, off)[0]
        off += 4
        for _ in range(cnt):
            end = message.index(b"\x00", off)
            name = message[off:end].decode("utf-8", errors="replace")
            off = end + 1
            rtype = struct.unpack_from("<I", message, off)[0]
            off += 4
            if rtype != ti:
                raise ValueError(f"Record type mismatch for {name!r}: {rtype} != {ti}")
            if ti == 1:
                val = struct.unpack_from("<I", message, off)[0]
                off += 4
            elif ti == 2:
                val = struct.unpack_from("<Q", message, off)[0]
                off += 8
            elif ti == 3:
                end = message.index(b"\x00", off)
                val = message[off:end].decode("utf-8", errors="replace")
                off = end + 1
            elif ti == 4:
                end = off
                while not (message[end] == 0 and message[end + 1] == 0):
                    end += 2
                val = message[off:end].decode("utf-16le", errors="replace")
                off = end + 2
            elif ti == 5:
                ln = struct.unpack_from("<Q", message, off)[0]
                off += 8
                val = message[off:off + ln]
                off += ln
            else:
                raise ValueError(f"Unknown type {ti}")
            records.append((ti, name, val))
    if off != len(message):
        raise ValueError(f"Trailing bytes after NBS parse: consumed {off} of {len(message)}")
    return records


def format_nbs_lines(records) -> str:
    out = []
    for ti, name, val in records:
        if ti == 5:
            vstr = f"bin[{len(val)}] {val.hex()}"
        else:
            vstr = str(val)
        out.append(f"T{ti}\t{name}\t{vstr}")
    return "\n".join(out) + "\n"
