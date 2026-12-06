"""Text and JSON-friendly rendering of parsed TLV trees."""

from __future__ import annotations

from typing import Dict, List

from .interpret import interpret
from .tags import name_of
from .tlv import TLV, walk

SENSITIVE = {"5A", "57", "5F20", "9F0B", "9F1F", "9F20", "5F53"}


def _context(nodes: List[TLV]) -> Dict[str, bytes]:
    ctx: Dict[str, bytes] = {}
    for _, node in walk(nodes):
        ctx.setdefault(node.tag, node.value)
    return ctx


def _hex_for(node: TLV, mask: bool) -> str:
    if mask and node.tag in SENSITIVE:
        return "<masked>"
    return node.hex


def to_text(nodes: List[TLV], *, mask: bool = True) -> str:
    ctx = _context(nodes)
    lines = []
    for depth, node in walk(nodes):
        pad = "  " * depth
        lines.append(f"{pad}{node.tag:<5} {name_of(node.tag)} [{node.length}]")
        if node.constructed:
            continue
        lines.append(f"{pad}      {_hex_for(node, mask)}")
        for item in interpret(node.tag, node.value, mask=mask, context=ctx):
            lines.append(f"{pad}      -> {item}")
    return "\n".join(lines)


def to_dict(nodes: List[TLV], *, mask: bool = True) -> List[dict]:
    ctx = _context(nodes)

    def conv(node: TLV) -> dict:
        d = {"tag": node.tag, "name": name_of(node.tag), "length": node.length}
        if node.constructed:
            d["children"] = [conv(c) for c in node.children]
        else:
            d["hex"] = _hex_for(node, mask)
            meaning = interpret(node.tag, node.value, mask=mask, context=ctx)
            if meaning:
                d["meaning"] = meaning
        return d

    return [conv(n) for n in nodes]
