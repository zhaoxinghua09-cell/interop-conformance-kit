#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""RFC 8785 (JSON Canonicalization Scheme) — full, not a subset.

The earlier `scitt_lite.canonical_json` was a subset: sorted keys, compact JSON, and floats
refused. That is safe but not interoperable — two implementations that disagree about how 1e-7 is
written produce different digests for the same request, and then `binding_request_hash` proves
nothing. The three places RFC 8785 is stricter than "sorted compact JSON":

  1. strings escape only `"`, `\\`, the five short controls, and other code points below 0x20 as
     `\\u00xx` lowercase; everything else is emitted as UTF-8;
  2. numbers use ECMAScript Number::toString (shortest round-trip, `1e+30`, `0.002`, and `-0` -> `0`);
  3. object keys sort by **UTF-16 code units**, not code points. These disagree for astral
     characters: U+1F602 sorts before U+FB33 in UTF-16 because 0xD83D < 0xFB33, while code-point
     order says the opposite. The official test data exercises exactly this.

    python tools/jcs.py <input.json>          # print the canonical form
    python tools/jcs_conformance.py <dir>     # run the official vectors
"""
from __future__ import annotations

import decimal
import json
import math
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

SHORT = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f",
         "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _escape_string(s):
    out = ['"']
    for ch in s:
        if ch in SHORT:
            out.append(SHORT[ch])
        else:
            o = ord(ch)
            if o < 0x20:
                out.append("\\u%04x" % o)
            else:
                out.append(ch)
    out.append('"')
    return "".join(out)


def _es_number(x):
    """ECMAScript Number::toString for a finite double (RFC 8785 §3.2.2.3)."""
    if isinstance(x, bool):
        raise TypeError("bool is not a number")
    if isinstance(x, int):
        # RFC 8785's input domain is the IEEE-754 double. An integer beyond +/-2**53 cannot make
        # that round trip, and printing it exactly would produce a digest that no conforming
        # implementation can reproduce - silently. Refuse instead.
        if abs(x) > 2 ** 53:
            raise ValueError(
                "integer %d is outside the IEEE-754 exact range (|x| > 2**53); RFC 8785 cannot "
                "canonicalise it faithfully" % x)
        return str(x)
    if not isinstance(x, float):
        raise TypeError("unsupported number type %r" % type(x))
    if math.isnan(x) or math.isinf(x):
        raise ValueError("NaN and Infinity are not valid JSON")
    if x == 0:
        return "0"          # covers -0.0
    d = decimal.Decimal(repr(x))
    sign, digits, exp = d.as_tuple()
    digits = "".join(str(v) for v in digits).lstrip("0") or "0"
    if digits == "0":
        return "0"
    # ECMAScript drops trailing zeros of the significand: 56.0 must print as "56", not "56.0".
    # Stripping a zero divides the significand by ten, so the exponent has to give it back.
    while len(digits) > 1 and digits.endswith("0"):
        digits = digits[:-1]
        exp += 1
    k = len(digits)
    n = exp + k
    neg = "-" if sign else ""
    if k <= n <= 21:
        return neg + digits + "0" * (n - k)
    if 0 < n <= 21:
        return neg + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return neg + "0." + "0" * (-n) + digits
    e = n - 1
    mant = digits if k == 1 else digits[0] + "." + digits[1:]
    return neg + mant + "e" + ("+" if e >= 0 else "-") + str(abs(e))


def _utf16_key(s):
    return s.encode("utf-16-be", "surrogatepass")


def canonicalize(obj):
    """Return the RFC 8785 canonical form as UTF-8 bytes."""
    if obj is None:
        return b"null"
    if obj is True:
        return b"true"
    if obj is False:
        return b"false"
    if isinstance(obj, str):
        return _escape_string(obj).encode("utf-8")
    if isinstance(obj, (int, float)):
        return _es_number(obj).encode("ascii")
    if isinstance(obj, list):
        return b"[" + b",".join(canonicalize(v) for v in obj) + b"]"
    if isinstance(obj, dict):
        for k in obj:
            if not isinstance(k, str):
                raise TypeError("object keys must be strings, got %r" % type(k))
        parts = []
        for k in sorted(obj, key=_utf16_key):
            parts.append(_escape_string(k).encode("utf-8") + b":" + canonicalize(obj[k]))
        return b"{" + b",".join(parts) + b"}"
    raise TypeError("value of type %r is not JSON" % type(obj))


def main():
    if len(sys.argv) < 2:
        print("usage: jcs.py <input.json>")
        return 2
    doc = json.load(open(sys.argv[1], encoding="utf-8-sig"))
    sys.stdout.buffer.write(canonicalize(doc) + b"\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
