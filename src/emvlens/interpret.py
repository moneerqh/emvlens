"""Human-readable interpretation of EMV data element values."""

from __future__ import annotations

from typing import Dict, List, Optional

from .tags import COUNTRIES, CURRENCIES, format_of
from .tlv import TLVError, _read_length, _read_tag
from . import tags as _tags

# --- bit maps -------------------------------------------------------------
# Each list holds one entry per byte; each byte entry maps bit (8..1) -> meaning.

TVR_BITS = [
    {8: "Offline data authentication was not performed", 7: "SDA failed",
     6: "ICC data missing", 5: "Card appears on terminal exception file",
     4: "DDA failed", 3: "CDA failed", 2: "SDA selected"},
    {8: "ICC and terminal have different application versions",
     7: "Expired application", 6: "Application not yet effective",
     5: "Requested service not allowed for card product", 4: "New card"},
    {8: "Cardholder verification was not successful", 7: "Unrecognised CVM",
     6: "PIN Try Limit exceeded",
     5: "PIN entry required and PIN pad not present or not working",
     4: "PIN entry required, PIN pad present, but PIN was not entered",
     3: "Online PIN entered"},
    {8: "Transaction exceeds floor limit",
     7: "Lower consecutive offline limit exceeded",
     6: "Upper consecutive offline limit exceeded",
     5: "Transaction selected randomly for online processing",
     4: "Merchant forced transaction online"},
    {8: "Default TDOL used", 7: "Issuer authentication failed",
     6: "Script processing failed before final GENERATE AC",
     5: "Script processing failed after final GENERATE AC"},
]

TSI_BITS = [
    {8: "Offline data authentication was performed",
     7: "Cardholder verification was performed",
     6: "Card risk management was performed",
     5: "Issuer authentication was performed",
     4: "Terminal risk management was performed",
     3: "Script processing was performed"},
    {},
]

AIP_BITS = [
    {7: "SDA supported", 6: "DDA supported", 5: "Cardholder verification is supported",
     4: "Terminal risk management is to be performed",
     3: "Issuer authentication is supported", 1: "CDA supported"},
    {},  # byte 2 is kernel-specific for contactless; left raw
]

TERMCAP_BITS = [
    {8: "Manual key entry", 7: "Magnetic stripe", 6: "IC with contacts"},
    {8: "Plaintext PIN for ICC verification", 7: "Enciphered PIN for online verification",
     6: "Signature (paper)", 5: "Enciphered PIN for offline verification",
     4: "No CVM required"},
    {8: "SDA", 7: "DDA", 6: "Card capture", 4: "CDA"},
]

CVM_CODES = {
    0x00: "Fail CVM processing",
    0x01: "Plaintext PIN verification performed by ICC",
    0x02: "Enciphered PIN verified online",
    0x03: "Plaintext PIN verification by ICC and signature (paper)",
    0x04: "Enciphered PIN verification performed by ICC",
    0x05: "Enciphered PIN verification by ICC and signature (paper)",
    0x1E: "Signature (paper)",
    0x1F: "No CVM required",
    0x3F: "No CVM performed",
}

CVM_CONDITIONS = {
    0x00: "Always",
    0x01: "If unattended cash",
    0x02: "If not unattended cash and not manual cash and not purchase with cashback",
    0x03: "If terminal supports the CVM",
    0x04: "If manual cash",
    0x05: "If purchase with cashback",
    0x06: "If transaction is in the application currency and is under X value",
    0x07: "If transaction is in the application currency and is over X value",
    0x08: "If transaction is in the application currency and is under Y value",
    0x09: "If transaction is in the application currency and is over Y value",
}

CVM_RESULT = {0x00: "Unknown", 0x01: "Failed", 0x02: "Successful"}

TXN_TYPES = {
    "00": "Purchase of goods or services", "01": "Cash advance / withdrawal",
    "09": "Purchase with cashback", "20": "Refund / return",
    "30": "Balance inquiry",
}

TERM_OPERATOR = {"1": "Financial institution", "2": "Merchant", "3": "Cardholder"}
TERM_ENV = {
    "1": "Attended, online only", "2": "Attended, offline with online capability",
    "3": "Attended, offline only", "4": "Unattended, online only",
    "5": "Unattended, offline with online capability", "6": "Unattended, offline only",
}

CID_TYPES = {0b00: "AAC (declined)", 0b01: "TC (approved offline)",
             0b10: "ARQC (go online)", 0b11: "RFU"}
CID_REASONS = {0b000: "No information given", 0b001: "Service not allowed",
               0b010: "PIN Try Limit exceeded", 0b011: "Issuer authentication failed"}


def bits_set(value: bytes, bitmap: List[Dict[int, str]]) -> List[str]:
    out = []
    for i, byte in enumerate(value[: len(bitmap)]):
        for bit, meaning in bitmap[i].items():
            if byte & (1 << (bit - 1)):
                out.append(f"B{i + 1}b{bit}: {meaning}")
    return out


# --- helpers ----------------------------------------------------------------

def mask_pan(pan: str) -> str:
    if len(pan) <= 10:
        return pan[:2] + "*" * max(len(pan) - 2, 0)
    return pan[:6] + "*" * (len(pan) - 10) + pan[-4:]


def _ascii(value: bytes) -> str:
    return value.decode("latin-1").rstrip()


def _bcd(value: bytes) -> str:
    return value.hex().upper()


def _yymmdd(digits: str) -> str:
    if len(digits) != 6 or not digits.isdigit():
        return digits
    return f"20{digits[0:2]}-{digits[2:4]}-{digits[4:6]}"


def parse_dol(value: bytes) -> List[str]:
    """A DOL is a list of (tag, length) pairs without values."""
    items, pos = [], 0
    while pos < len(value):
        tag, pos = _read_tag(value, pos)
        length, pos = _read_length(value, pos)
        items.append(f"{tag} ({length} bytes) {_tags.name_of(tag)}")
    return items


def parse_afl(value: bytes) -> List[str]:
    if len(value) % 4:
        return [f"malformed AFL (length {len(value)} is not a multiple of 4)"]
    out = []
    for i in range(0, len(value), 4):
        sfi, first, last, oda = value[i] >> 3, value[i + 1], value[i + 2], value[i + 3]
        out.append(f"SFI {sfi}: records {first}-{last}, {oda} used for offline data authentication")
    return out


def parse_cvm_list(value: bytes) -> List[str]:
    if len(value) < 8 or (len(value) - 8) % 2:
        return [f"malformed CVM List (length {len(value)})"]
    x = int.from_bytes(value[0:4], "big")
    y = int.from_bytes(value[4:8], "big")
    out = [f"Amount X = {x}, Amount Y = {y}"]
    for i in range(8, len(value), 2):
        out.append("Rule: " + describe_cvm(value[i], value[i + 1]))
    return out


def describe_cvm(code: int, condition: int) -> str:
    method = CVM_CODES.get(code & 0x3F, f"Proprietary/RFU method 0x{code & 0x3F:02X}")
    cond = CVM_CONDITIONS.get(condition, f"RFU/proprietary condition 0x{condition:02X}")
    nxt = "apply next rule if this fails" if code & 0x40 else "fail cardholder verification if this fails"
    return f"{method} | {cond} | {nxt}"


# --- main entry -----------------------------------------------------------

def interpret(tag: str, value: bytes, *, mask: bool = True,
              context: Optional[Dict[str, bytes]] = None) -> List[str]:
    """Return lines describing the value. Empty list means 'nothing beyond hex'."""
    fmt = format_of(tag)
    context = context or {}
    try:
        if fmt in ("an", "ans"):
            return [repr(_ascii(value))]
        if fmt == "n":
            return [_bcd(value).lstrip("0") or "0"] if tag in ("9F41", "9F01") else [_bcd(value)]
        if fmt == "pan":
            pan = _bcd(value).rstrip("F")
            return [mask_pan(pan) if mask else pan]
        if fmt == "track2":
            digits = _bcd(value).rstrip("F")
            if "D" not in digits:
                return ["no field separator found"]
            pan, rest = digits.split("D", 1)
            exp, svc = rest[0:4], rest[4:7]
            return [f"PAN {mask_pan(pan) if mask else pan}",
                    f"Expiry {exp[2:4]}/{exp[0:2]} (MM/YY)", f"Service code {svc}"]
        if fmt == "date":
            return [_yymmdd(_bcd(value))]
        if fmt == "time":
            d = _bcd(value)
            return [f"{d[0:2]}:{d[2:4]}:{d[4:6]}"]
        if fmt == "currency":
            code = _bcd(value)[-3:]
            alpha = CURRENCIES.get(code, ("unknown",))[0]
            return [f"{code} = {alpha}"]
        if fmt == "country":
            code = _bcd(value)[-3:]
            return [f"{code} = {COUNTRIES.get(code, 'unknown')}"]
        if fmt == "amount":
            raw = int(_bcd(value))
            cur = context.get("5F2A")
            exp = None
            if "5F36" in context:
                exp = int(_bcd(context["5F36"]))
            elif cur is not None:
                exp = CURRENCIES.get(_bcd(cur)[-3:], (None, None))[1]
            if exp is None:
                return [f"{raw} (minor units)"]
            alpha = CURRENCIES.get(_bcd(cur)[-3:], ("",))[0] if cur is not None else ""
            return [f"{raw / (10 ** exp):.{exp}f} {alpha}".rstrip()]
        if fmt == "counter":
            return [str(int.from_bytes(value, "big"))]
        if fmt == "tvr":
            hits = bits_set(value, TVR_BITS)
            return hits or ["No bits set"]
        if fmt == "tsi":
            return bits_set(value, TSI_BITS) or ["No bits set"]
        if fmt == "aip":
            return bits_set(value, AIP_BITS) or ["No bits set"]
        if fmt == "termcap":
            return bits_set(value, TERMCAP_BITS) or ["No bits set"]
        if fmt == "cid" and value:
            b = value[0]
            lines = [CID_TYPES[(b >> 6) & 0b11]]
            if b & 0x08:
                lines.append("Advice required")
            reason = b & 0x07
            if reason:
                lines.append(CID_REASONS.get(reason, f"RFU reason code {reason}"))
            return lines
        if fmt == "cvmresults" and len(value) == 3:
            return [describe_cvm(value[0], value[1]).rsplit(" | ", 1)[0],
                    f"Result: {CVM_RESULT.get(value[2], f'RFU 0x{value[2]:02X}')}"]
        if fmt == "cvmlist":
            return parse_cvm_list(value)
        if fmt == "dol":
            return parse_dol(value)
        if fmt == "afl":
            return parse_afl(value)
        if fmt == "txntype":
            code = _bcd(value)
            return [f"{code} = {TXN_TYPES.get(code, 'other / scheme-specific')}"]
        if fmt == "termtype":
            d = _bcd(value)
            if len(d) == 2:
                return [f"{TERM_OPERATOR.get(d[0], 'unknown operator')}, "
                        f"{TERM_ENV.get(d[1], 'unknown environment')}"]
    except (ValueError, IndexError, KeyError, TLVError) as exc:
        return [f"could not interpret: {exc}"]
    return []
