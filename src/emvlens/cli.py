"""Command line interface: emvlens <hex> | emvlens - (read stdin)."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .render import to_dict, to_text
from .tags import TAGS
from .tlv import TLVError, parse


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="emvlens",
        description="Decode EMV chip data (BER-TLV hex) into readable fields.",
    )
    p.add_argument("hex", nargs="?", help="hex string, or '-' to read from stdin")
    p.add_argument("--json", action="store_true", help="output JSON")
    p.add_argument("--no-mask", action="store_true",
                   help="show full PAN, track 2 and cardholder name (masked by default)")
    p.add_argument("--tag", help="look up a tag name, e.g. --tag 9F26")
    p.add_argument("--version", action="version", version=f"emvlens {__version__}")
    args = p.parse_args(argv)

    if args.tag:
        entry = TAGS.get(args.tag.upper())
        print(f"{args.tag.upper()}: {entry[0]}" if entry else f"{args.tag.upper()}: unknown tag")
        return 0 if entry else 1

    if args.hex is None or args.hex == "-":
        if args.hex is None and sys.stdin.isatty():
            p.print_help()
            return 2
        data = sys.stdin.read()
    else:
        data = args.hex

    try:
        nodes = parse(data)
    except TLVError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    mask = not args.no_mask
    if args.json:
        print(json.dumps(to_dict(nodes, mask=mask), indent=2, ensure_ascii=False))
    else:
        print(to_text(nodes, mask=mask))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
