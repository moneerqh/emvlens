# emvlens

[![tests](https://github.com/moneerqh/emvlens/actions/workflows/ci.yml/badge.svg)](https://github.com/moneerqh/emvlens/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.9%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

**Decode EMV chip data into plain English.** Paste the hex from ISO 8583 field 55, a terminal log or an APDU trace, and emvlens tells you what every tag means. That includes the TVR bits that caused a decline, the CVM that was used, whether the card asked to go online, and the amount in real currency units.

No dependencies. Pure Python 3.9+. PANs and track data are masked by default, so output is safe to paste into tickets.

## Why

Anyone who supports card acquiring ends up decoding field 55 by hand: looking up `95` in EMV Book 3, counting bits, and remembering that JOD, KWD and BHD have three decimals. emvlens does it in one command.

## Install

```bash
pip install git+https://github.com/moneerqh/emvlens
```

## Use

```bash
emvlens 9F2701809F360200A5950580000480009F02060000000250005F2A020400
```

```
9F27  Cryptogram Information Data (CID) [1]
      80
      -> ARQC (go online)
9F36  Application Transaction Counter (ATC) [2]
      00A5
      -> 165
95    Terminal Verification Results (TVR) [5]
      8000048000
      -> B1b8: Offline data authentication was not performed
      -> B3b3: Online PIN entered
      -> B4b8: Transaction exceeds floor limit
9F02  Amount, Authorised (Numeric) [6]
      000000025000
      -> 25.000 JOD
5F2A  Transaction Currency Code [2]
      0400
      -> 400 = JOD
```

More options:

```bash
emvlens - < examples/field55_arqc.hex   # read from stdin or a file
emvlens <hex> --json                   # JSON for scripts and log pipelines
emvlens <hex> --no-mask                # show full PAN / track 2 (test cards only)
emvlens --tag 9F10                     # look up a tag name
```

Spaces, colons, newlines and a `0x` prefix in the input are ignored.

## As a library

```python
from emvlens import parse, find, interpret, to_dict

nodes = parse("9F270180950580000480009F360200A5")
tvr = find(nodes, "95")
print(interpret(tvr.tag, tvr.value))
# ['B1b8: Offline data authentication was not performed',
#  'B3b3: Online PIN entered', 'B4b8: Transaction exceeds floor limit']

to_dict(nodes)          # JSON-ready tree, masked by default
```

`encode(tag, value)` builds TLV too, which is handy for test fixtures and simulators.

## What it decodes

| Element | Tags | Output |
|---|---|---|
| Terminal Verification Results, Issuer Action Codes | 95, 9F0D, 9F0E, 9F0F | Every set bit, named per EMV Book 3 |
| Cryptogram Information Data | 9F27 | AAC / TC / ARQC, advice and reason codes |
| CVM List and CVM Results | 8E, 9F34 | Method, condition, fallback rule, result |
| AIP, Terminal Capabilities, TSI | 82, 9F33, 9B | Supported features as named bits |
| Amounts | 9F02, 9F03 | Decimal value using 5F36 or the currency's ISO 4217 exponent |
| Currency and country codes | 5F2A, 9F42, 5F28, 9F1A | ISO 4217 / ISO 3166 names, with good MENA coverage |
| Data Object Lists, AFL | 8C, 8D, 9F38, 97, 9F49, 94 | Requested tags and lengths, SFI record ranges |
| PAN, Track 2 | 5A, 57 | Masked PAN, expiry, service code |
| Dates, times, ATC, terminal type, transaction type | 9A, 9F21, 9F36, 9F35, 9C | Readable values |

Over 120 tags are named, covering EMV Books 3 and 4 plus common Visa and Mastercard tags. Constructed templates (6F, 70, 77, A5, BF0C and others) are expanded into a tree. Multi-byte tags, long length forms and 00/FF padding are handled.

## Limits

- Issuer Application Data (9F10) and other scheme-proprietary formats are shown as hex. Scheme-specific decoders are a good first contribution.
- Contactless kernel-specific bits (for example, AIP byte 2 and TTQ) are not interpreted yet.
- This is a diagnostic tool. It does no cryptography and does not validate cryptograms.

## Contributing

Issues and pull requests are welcome, especially new tag interpreters, scheme-specific IAD layouts, and anonymised real-world samples that decode incorrectly. See [CONTRIBUTING.md](CONTRIBUTING.md).

**Never post real card data.** Use test cards, or mask the PAN before sharing.

## License

MIT. See [LICENSE](LICENSE).
