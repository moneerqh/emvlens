"""BER-TLV parsing and encoding as used by EMV (EMV Book 3, Annex B)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Union


class TLVError(ValueError):
    """Raised when data is not valid BER-TLV."""


@dataclass
class TLV:
    """One decoded TLV object. Constructed objects carry their children."""

    tag: str  # upper-case hex, e.g. "9F26"
    length: int
    value: bytes
    offset: int  # byte offset of the tag in the original input
    children: List["TLV"] = field(default_factory=list)

    @property
    def constructed(self) -> bool:
        return is_constructed(self.tag)

    @property
    def hex(self) -> str:
        return self.value.hex().upper()

    def find(self, tag: str) -> Optional["TLV"]:
        """Depth-first search for the first object with this tag."""
        tag = tag.upper()
        for child in self.children:
            if child.tag == tag:
                return child
            hit = child.find(tag)
            if hit is not None:
                return hit
        return None


def clean_hex(data: str) -> bytes:
    """Turn a hex string (spaces, colons, newlines and a 0x prefix allowed) into bytes."""
    text = data.strip()
    if text.lower().startswith("0x"):
        text = text[2:]
    text = "".join(ch for ch in text if ch not in " \t\r\n:-_")
    if len(text) % 2:
        raise TLVError("hex input has an odd number of digits")
    try:
        return bytes.fromhex(text)
    except ValueError as exc:
        raise TLVError(f"input is not valid hex: {exc}") from None


def is_constructed(tag: str) -> bool:
    return bool(int(tag[:2], 16) & 0x20)


def _read_tag(buf: bytes, pos: int) -> tuple[str, int]:
    start = pos
    if pos >= len(buf):
        raise TLVError(f"unexpected end of data reading tag at offset {pos}")
    first = buf[pos]
    pos += 1
    if first & 0x1F == 0x1F:  # multi-byte tag
        while True:
            if pos >= len(buf):
                raise TLVError(f"truncated multi-byte tag at offset {start}")
            b = buf[pos]
            pos += 1
            if not b & 0x80:
                break
    return buf[start:pos].hex().upper(), pos


def _read_length(buf: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(buf):
        raise TLVError(f"unexpected end of data reading length at offset {pos}")
    first = buf[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    count = first & 0x7F
    if count == 0 or count > 4:
        raise TLVError(f"unsupported length form 0x{first:02X} at offset {pos - 1}")
    if pos + count > len(buf):
        raise TLVError(f"truncated length field at offset {pos - 1}")
    return int.from_bytes(buf[pos:pos + count], "big"), pos + count


def parse(data: Union[str, bytes, bytearray], *, recursive: bool = True, _base: int = 0) -> List[TLV]:
    """Parse a BER-TLV byte string (or hex string) into a list of TLV objects.

    Padding bytes 0x00 and 0xFF between objects are skipped, as EMV allows.
    """
    buf = clean_hex(data) if isinstance(data, str) else bytes(data)
    out: List[TLV] = []
    pos = 0
    while pos < len(buf):
        if buf[pos] in (0x00, 0xFF):
            pos += 1
            continue
        start = pos
        tag, pos = _read_tag(buf, pos)
        length, pos = _read_length(buf, pos)
        if pos + length > len(buf):
            raise TLVError(
                f"tag {tag} at offset {_base + start} declares {length} bytes "
                f"but only {len(buf) - pos} remain"
            )
        value = buf[pos:pos + length]
        pos += length
        node = TLV(tag=tag, length=length, value=value, offset=_base + start)
        if recursive and is_constructed(tag) and value:
            node.children = parse(value, recursive=True, _base=_base + (pos - length))
        out.append(node)
    return out


def walk(nodes: Iterable[TLV], depth: int = 0):
    """Yield (depth, node) for every object, depth first."""
    for node in nodes:
        yield depth, node
        yield from walk(node.children, depth + 1)


def find(nodes: Iterable[TLV], tag: str) -> Optional[TLV]:
    tag = tag.upper()
    for _, node in walk(nodes):
        if node.tag == tag:
            return node
    return None


def encode_length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def encode(tag: str, value: Union[bytes, str, List[bytes]]) -> bytes:
    """Build one TLV. value may be bytes, a hex string, or a list of encoded children."""
    if isinstance(value, list):
        body = b"".join(value)
    elif isinstance(value, str):
        body = clean_hex(value)
    else:
        body = bytes(value)
    return bytes.fromhex(tag) + encode_length(len(body)) + body
