## @file   gen_oui.py
#
#  @brief  Generate the bundled MAC prefix to vendor table
#
#  @date   2026-12-19
#  @author Aryan Kashem

"""
Build crates/core/assets/oui.tsv from a Wireshark manuf file, which tracks the IEEE registry.

Usage, python tools/gen_oui.py manuf.txt
Source, https://www.wireshark.org/download/automated/data/manuf (updated weekly)
"""

import sys
from pathlib import Path

OUTPUT = Path(__file__).resolve().parent.parent / "crates/core/assets/oui.tsv"  # Bundled table
DEFAULT_BITS = 24  # Block size when the prefix has no /bits suffix


def parse_line(line):
    """
    @brief Parse one manuf line
    @param line Tab-separated prefix, short name and full name
    @return (hex prefix, vendor), or None for comments and blanks
    """
    if not line.strip() or line.startswith("#"):
        return None
    block, _short, vendor = (field.strip() for field in line.split("\t", 2))
    prefix, _, bits = block.partition("/")
    # One hex digit per 4 bits, so 24 / 28 / 36 bits keep 6 / 7 / 9 digits
    digits = int(bits or DEFAULT_BITS) // 4
    return prefix.replace(":", "").lower()[:digits], " ".join(vendor.split())


def main():
    """
    @brief Convert the manuf file given on the command line
    """
    if len(sys.argv) != 2:
        sys.exit("usage: python tools/gen_oui.py manuf.txt")
    lines = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
    rows = sorted(filter(None, map(parse_line, lines)))
    OUTPUT.parent.mkdir(exist_ok=True)
    OUTPUT.write_text("".join(f"{p}\t{v}\n" for p, v in rows), encoding="utf-8", newline="\n")
    print(f"wrote {len(rows)} prefixes to {OUTPUT}")


if __name__ == "__main__":
    main()
