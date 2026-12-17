"""Making untrusted text safe to print on a terminal."""

import unicodedata

HIDDEN_CATEGORIES = ("Cc", "Cf", "Cs", "Co", "Zl", "Zp")


def visible(text, keep="\n\t"):
    """Show control and format characters (ANSI escapes, CR, bidi overrides, zero-width) as \\u{...}.

    Characters in `keep` pass through unchanged. Use keep="" for text that must stay on one line.
    """
    if not isinstance(text, str):
        text = str(text)
    out = []
    for ch in text:
        if ch in keep:
            out.append(ch)
        elif unicodedata.category(ch) in HIDDEN_CATEGORIES:
            out.append("\\u{%04x}" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


def one_line(text, limit=None):
    """visible() with newlines and tabs escaped too, optionally cut to `limit` characters (marked)."""
    shown = visible(text, keep="")
    if limit is not None and len(shown) > limit:
        shown = shown[:limit] + "... (%d more chars)" % (len(shown) - limit)
    return shown
