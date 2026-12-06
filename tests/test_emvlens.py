import json

import pytest

from emvlens import TLVError, encode, find, interpret, parse, to_dict, to_text
from emvlens.cli import main

# A synthetic ARQC field 55 as an acquirer would see it (test PAN, not a real card).
FIELD55 = b"".join([
    encode("9F26", "A1B2C3D4E5F60718"),        # Application Cryptogram
    encode("9F27", "80"),                      # CID: ARQC
    encode("9F10", "0110A00003220000000000000000000000FF"),
    encode("9F37", "DEADBEEF"),                # Unpredictable Number
    encode("9F36", "00A5"),                    # ATC = 165
    encode("95", "8000048000"),                # TVR
    encode("9A", "261206"),                    # Transaction Date
    encode("9C", "00"),                        # Purchase
    encode("9F02", "000000025000"),            # 25.000 JOD
    encode("5F2A", "0400"),                    # JOD
    encode("82", "1980"),                      # AIP
    encode("9F1A", "0400"),                    # Jordan
    encode("9F34", "420302"),                  # CVM Results: online PIN, success
    encode("9F33", "E0F8C8"),                  # Terminal Capabilities
    encode("9F35", "22"),                      # Terminal Type
    encode("9F21", "143015"),                  # Transaction Time
    encode("5A", "4761730000000010"),          # Visa test PAN
    encode("5F34", "01"),
    encode("5F24", "281231"),
]).hex().upper()


def test_parse_basic_tags():
    nodes = parse(FIELD55)
    tags = [n.tag for n in nodes]
    assert tags[:4] == ["9F26", "9F27", "9F10", "9F37"]
    assert find(nodes, "9F26").hex == "A1B2C3D4E5F60718"
    assert find(nodes, "9F36").value == b"\x00\xa5"


def test_constructed_template_nesting():
    data = encode("77", [encode("9F27", "80"), encode("9F36", "0001"), encode("9F26", "00" * 8)])
    nodes = parse(data)
    assert len(nodes) == 1 and nodes[0].constructed
    assert [c.tag for c in nodes[0].children] == ["9F27", "9F36", "9F26"]
    assert nodes[0].find("9F36").value == b"\x00\x01"


def test_long_length_forms():
    body = b"\x11" * 200
    data = encode("9F46", body)
    assert data[2:4] == b"\x81\xc8"
    assert parse(data)[0].length == 200
    body = b"\x22" * 300
    data = encode("90", body)
    assert data[1:4] == b"\x82\x01\x2c"
    assert parse(data)[0].value == body


def test_padding_skipped():
    assert [n.tag for n in parse("00009F270140FFFF")] == ["9F27"]


def test_hex_input_tolerant():
    assert parse("9f 27 01 80")[0].tag == "9F27"
    assert parse("0x9F:27:01:80")[0].tag == "9F27"


@pytest.mark.parametrize("bad", ["9F2702", "9F", "9F27", "9F2701", "123", "ZZ"])
def test_malformed_input_raises(bad):
    with pytest.raises(TLVError):
        parse(bad)


def test_tvr_bits():
    lines = interpret("95", bytes.fromhex("8000048000"))
    assert "B1b8: Offline data authentication was not performed" in lines
    assert "B3b3: Online PIN entered" in lines
    assert "B4b8: Transaction exceeds floor limit" in lines
    assert interpret("95", bytes(5)) == ["No bits set"]


def test_cid_types():
    assert interpret("9F27", b"\x80") == ["ARQC (go online)"]
    assert interpret("9F27", b"\x40") == ["TC (approved offline)"]
    assert interpret("9F27", b"\x0a")[0] == "AAC (declined)"
    assert "PIN Try Limit exceeded" in interpret("9F27", b"\x0a")


def test_amount_uses_currency_exponent():
    ctx = {"5F2A": bytes.fromhex("0400")}  # JOD, 3 decimals
    assert interpret("9F02", bytes.fromhex("000000025000"), context=ctx) == ["25.000 JOD"]
    ctx = {"5F2A": bytes.fromhex("0840")}  # USD, 2 decimals
    assert interpret("9F02", bytes.fromhex("000000001999"), context=ctx) == ["19.99 USD"]
    assert interpret("9F02", bytes.fromhex("000000000100")) == ["100 (minor units)"]


def test_currency_and_country():
    assert interpret("5F2A", bytes.fromhex("0818")) == ["818 = EGP"]
    assert interpret("9F1A", bytes.fromhex("0400")) == ["400 = Jordan"]


def test_pan_masked_by_default():
    v = bytes.fromhex("4761730000000010")
    assert interpret("5A", v) == ["476173******0010"]
    assert interpret("5A", v, mask=False) == ["4761730000000010"]


def test_track2():
    v = bytes.fromhex("4761730000000010D2812201123456789F")
    lines = interpret("57", v)
    assert lines[0] == "PAN 476173******0010"
    assert lines[1] == "Expiry 12/28 (MM/YY)"
    assert lines[2] == "Service code 201"


def test_cvm_results_and_list():
    assert interpret("9F34", bytes.fromhex("1E0300"))[-1] == "Result: Unknown"
    assert interpret("9F34", bytes.fromhex("420302"))[0].startswith("Enciphered PIN verified online")
    lines = interpret("8E", bytes.fromhex("000000000000000042031E031F00"))
    assert lines[0] == "Amount X = 0, Amount Y = 0"
    assert len(lines) == 4
    assert "apply next rule" in lines[1]


def test_dol_and_afl():
    assert interpret("9F38", bytes.fromhex("9F66049F02065F2A02")) == [
        "9F66 (4 bytes) Terminal Transaction Qualifiers (TTQ, Visa)",
        "9F02 (6 bytes) Amount, Authorised (Numeric)",
        "5F2A (2 bytes) Transaction Currency Code",
    ]
    assert interpret("94", bytes.fromhex("08010100")) == [
        "SFI 1: records 1-1, 0 used for offline data authentication"
    ]


def test_aip_and_termcap():
    assert "B1b7: SDA supported" in interpret("82", bytes.fromhex("5800"))
    caps = interpret("9F33", bytes.fromhex("E0F8C8"))
    assert "B1b6: IC with contacts" in caps and "B3b4: CDA" in caps


def test_render_text_and_json_mask():
    data = encode("5A", "4761730000000010") + encode("9F27", "80")
    text = to_text(parse(data))
    assert "476173******0010" in text and "4761730000000010" not in text
    d = to_dict(parse(data))
    assert d[0]["hex"] == "<masked>"
    assert d[1]["meaning"] == ["ARQC (go online)"]


def test_cli(capsys):
    assert main(["9F270180", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out[0]["tag"] == "9F27"
    assert main(["--tag", "9f26"]) == 0
    assert "Application Cryptogram" in capsys.readouterr().out
    assert main(["9F2702"]) == 1
