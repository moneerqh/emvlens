# Contributing to emvlens

Thanks for helping make EMV data easier to read.

## Setup

```bash
git clone https://github.com/moneerqh/emvlens
cd emvlens
pip install -e ".[test]"
pytest
```

## Good first contributions

- **New tags.** Add the tag to `src/emvlens/tags.py` with its name and format.
- **New interpreters.** Add a format and handle it in `src/emvlens/interpret.py`. Contactless TTQ/CTQ bits and scheme IAD layouts are open.
- **Currencies and countries.** Extend the tables in `tags.py`.
- **Bug reports.** Include the hex input, what emvlens printed, and what you expected, with a spec reference if you have one.

Every change needs a test in `tests/`.

## Card data

Never commit or post real PANs, track data, cardholder names or keys. Use scheme test cards or replace digits before sharing. Pull requests that contain live card data will be closed and the data purged.

## Style

Keep it dependency-free and Python 3.9 compatible. Cite the EMV book or scheme document when you add bit meanings.
