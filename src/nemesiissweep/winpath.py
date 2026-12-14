"""Windows path helpers that work the same on any host OS."""

from __future__ import annotations

import re
import unicodedata

# Characters that render like Latin letters in a typical UI font. Applied before
# lower-casing so that a capital I reads as a lower-case l, as in Unit 42's
# defauIt.aspx.
_CONFUSABLE = str.maketrans(
    {
        "I": "l",
        "1": "l",
        "|": "l",
        "\u0131": "i",
        "0": "o",
        "\u0430": "a",
        "\u0435": "e",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0445": "x",
        "\u0456": "i",
        "\u04cf": "l",
        "\u03bf": "o",
        "\u03b1": "a",
        "\u0455": "s",
    }
)


def norm(path: str) -> str:
    """Lower-case, backslash-separated, no surrounding quotes or trailing separator."""
    p = path.strip().strip('"').replace("/", "\\")
    lead = "\\\\" if p.startswith("\\\\") else ""
    body = re.sub(r"\\+", r"\\", p[len(lead) :])
    return (lead + body).rstrip("\\").lower()


def basename(path: str) -> str:
    return path.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1]


def dirname(path: str) -> str:
    p = path.replace("/", "\\").rstrip("\\")
    return p.rsplit("\\", 1)[0] if "\\" in p else ""


def skeleton(name: str) -> str:
    return unicodedata.normalize("NFKC", name).translate(_CONFUSABLE).lower()


def lookalike_of(name: str, target: str) -> bool:
    """True when ``name`` reads as ``target`` but is not it, ignoring case."""
    return name.lower() != target.lower() and skeleton(name) == skeleton(target)


def has_part(npath: str, part: str) -> bool:
    """Whether a normalised path contains ``part`` as whole components."""
    return f"\\{part}\\" in f"\\{npath}\\"
