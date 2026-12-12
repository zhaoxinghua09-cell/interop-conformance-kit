#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Check that CBOR bytes use the preferred (deterministic) serialization.

The statement-encoding vector set from action-state-group/scitt-cose asks a different question from
the receipt vectors: not "is this signature valid" but "may a verifier accept these bytes at all".
Its 51 cases are the rules a COSE protected header should meet:

  * every head is the shortest that encodes its argument (RFC 8949 §4.2.1 preferred serialization);
  * no tags and no indefinite-length items inside headers;
  * map keys are not duplicated - including the equal-but-differently-typed pairs (1 vs true,
    1 vs 1.0, 0.0 vs -0.0) that quietly turn a header into two different maps;
  * text strings are valid UTF-8;
  * no trailing octets after the top-level item;
  * floats use the shortest form that round-trips, and NaN is the 16-bit `f97e00`.

What it does NOT check, deliberately: key *ordering*. Their own `unsorted-map` and
`outer-unsorted-unprotected` cases are expected to be accepted, so ordering is not part of this
profile's acceptance rule, and enforcing it here would reject vectors that are correct.

    python tools/cbor_preferred.py --cases <cases.json>
    python tools/cbor_preferred.py --hex a20127186300
"""
from __future__ import annotations

import argparse
import json
import struct
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def _head_len(ai, b, i, errs, what):
    """Return (value, next_index) for an additional-info argument, checking minimal encoding."""
    if ai < 24:
        return ai, i
    if ai == 24:
        if i >= len(b):
            errs.append("truncated %s" % what)
            return None, i
        v = b[i]
        if v < 24:
            errs.append("%s uses a 1-byte argument for %d (shorter form exists)" % (what, v))
        return v, i + 1
    if ai == 25:
        if i + 2 > len(b):
            errs.append("truncated %s" % what)
            return None, i
        v = int.from_bytes(b[i:i + 2], "big")
        if v < 256:
            errs.append("%s uses a 2-byte argument for %d" % (what, v))
        return v, i + 2
    if ai == 26:
        if i + 4 > len(b):
            errs.append("truncated %s" % what)
            return None, i
        v = int.from_bytes(b[i:i + 4], "big")
        if v < 65536:
            errs.append("%s uses a 4-byte argument for %d" % (what, v))
        return v, i + 4
    if ai == 27:
        if i + 8 > len(b):
            errs.append("truncated %s" % what)
            return None, i
        v = int.from_bytes(b[i:i + 8], "big")
        if v < 4294967296:
            errs.append("%s uses an 8-byte argument for %d" % (what, v))
        return v, i + 8
    errs.append("%s uses reserved additional information %d" % (what, ai))
    return None, i


def _float_shortest(major7_ai, payload, errs):
    """Validate a float against the preferred shortest form."""
    if major7_ai == 25:
        return
    if major7_ai == 26:
        v = struct.unpack(">f", payload)[0]
        if v != v:  # NaN at 32 bits is not the shortest form either
            errs.append("NaN must use the 16-bit form f97e00")
            return
        try:
            if struct.unpack(">e", struct.pack(">e", v))[0] == v:
                errs.append("float uses 32-bit form but the value fits in 16 bits")
        except (OverflowError, struct.error):
            pass
        return
    if major7_ai == 27:
        v = struct.unpack(">d", payload)[0]
        if v != v:  # NaN
            errs.append("NaN must use the 16-bit form f97e00")
            return
        try:
            if struct.unpack(">e", struct.pack(">e", v))[0] == v:
                errs.append("float uses 64-bit form but the value fits in 16 bits")
        except (OverflowError, struct.error):
            pass


def _is_simple(v):
    """A CBOR simple value is a distinct type, not a number.

    The vector set rejects `{1: .., simple(1): ..}` but *accepts* `{simple(1): .., 1.0: ..}`, so
    simple(1) collides with the integer 1 and not with the float 1.0. Unwrapping every simple value
    to a number made the second case look like a duplicate.
    """
    return type(v).__name__ == "CBORSimpleValue"


def _same_key(a, b):
    """Values that make two map keys indistinguishable to a decoder.

    The vector set rejects `{1: .., true: ..}` and `{0: .., false: ..}` even though the encodings
    differ, because a decoder that resolves them produces one map with one entry. NaN is the
    opposite case: `{NaN: 0, NaN: 1}` is *accepted* because NaN != NaN, so two NaN keys are two
    keys. Both of those sent this function the wrong answer on the first pass.
    """
    if _is_simple(a) or _is_simple(b):
        if _is_simple(a) and _is_simple(b):
            return a.value == b.value
        simple, other = (a, b) if _is_simple(a) else (b, a)
        if isinstance(other, bool):
            return False
        if isinstance(other, int):
            return simple.value == other
        return False          # simple(1) vs 1.0 is a different type: not a duplicate
    if isinstance(a, float) and a != a:
        return False
    if isinstance(b, float) and b != b:
        return False
    if isinstance(a, bool) or isinstance(b, bool):
        # bool is a subclass of int in Python, so 0/False and 1/True collide numerically
        if isinstance(a, (int, float)) and isinstance(b, (int, float)):
            return int(a) == int(b)
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if type(a) is type(b):
        return a == b
    return False


def _walk(b, i, errs, depth=0):
    if depth > 64:
        errs.append("nesting too deep")
        return len(b)
    if i >= len(b):
        errs.append("truncated item")
        return i
    ib = b[i]
    major, ai = ib >> 5, ib & 0x1F
    i += 1

    if major in (0, 1):
        _, i = _head_len(ai, b, i, errs, "integer")
        return i
    if major in (2, 3):
        if ai == 31:
            errs.append("indefinite-length %s" % ("byte string" if major == 2 else "text string"))
            return len(b)
        n, i = _head_len(ai, b, i, errs, "string length")
        if n is None:
            return len(b)
        if i + n > len(b):
            errs.append("truncated string")
            return len(b)
        if major == 3:
            try:
                b[i:i + n].decode("utf-8")
            except UnicodeDecodeError:
                errs.append("text string is not valid UTF-8")
        return i + n
    if major == 4:
        if ai == 31:
            errs.append("indefinite-length array")
            return len(b)
        n, i = _head_len(ai, b, i, errs, "array length")
        if n is None:
            return len(b)
        for _ in range(n):
            i = _walk(b, i, errs, depth + 1)
        return i
    if major == 5:
        if ai == 31:
            errs.append("indefinite-length map")
            return len(b)
        n, i = _head_len(ai, b, i, errs, "map length")
        if n is None:
            return len(b)
        keys = []
        for _ in range(n):
            start = i
            i = _walk(b, i, errs, depth + 1)
            raw = b[start:i]
            k_val = None
            try:
                import cbor2
                k_val = cbor2.loads(raw)
            except Exception:
                pass
            keys.append((raw, k_val))
            i = _walk(b, i, errs, depth + 1)
        for x in range(len(keys)):
            for y in range(x + 1, len(keys)):
                if keys[x][0] == keys[y][0] and not (
                        isinstance(keys[x][1], float) and keys[x][1] != keys[x][1]):
                    errs.append("duplicate map key %r" % (keys[x][1],))
                elif keys[x][1] is not None and keys[y][1] is not None \
                        and _same_key(keys[x][1], keys[y][1]):
                    errs.append("map keys %r and %r are equal values" % (keys[x][1], keys[y][1]))
        return i
    if major == 6:
        errs.append("tag is not allowed in a header")
        return _walk(b, i, errs, depth + 1)
    # major 7
    if ai < 24:
        return i
    if ai == 24:
        if i >= len(b):
            errs.append("truncated simple value")
            return i
        v = b[i]
        if v < 32:
            errs.append("simple value %d should use the immediate form" % v)
        return i + 1
    if ai == 25:
        return i + 2
    if ai == 26:
        if i + 4 > len(b):
            errs.append("truncated float")
            return i
        _float_shortest(26, b[i:i + 4], errs)
        return i + 4
    if ai == 27:
        if i + 8 > len(b):
            errs.append("truncated float")
            return i
        _float_shortest(27, b[i:i + 8], errs)
        return i + 8
    errs.append("reserved additional information %d in major type 7" % ai)
    return i


def check(data: bytes):
    """Validate one item: a header map, or a whole COSE_Sign1 statement.

    The companion `.cose` files are complete statements, so the outer CBOR tag 18 is required and
    must not be reported as a stray tag. Everything below it is held to the same preferred-encoding
    rules, and the protected bstr's *contents* are a header that gets its own pass.
    """
    errs = []
    body = data
    if data[:1] == b"\xd2":          # #6.18(COSE_Sign1) - signal, not a violation
        body = data[1:]
    end = _walk(body, 0, errs)
    if end != len(body):
        errs.append("trailing %d octet(s) after the top-level item" % (len(body) - end))

    # If this is a COSE array, the protected header lives inside a bstr and needs its own pass.
    try:
        import cbor2
        decoded = cbor2.loads(data)
        inner = decoded.value if hasattr(decoded, "value") else decoded
        if isinstance(inner, (list, tuple)) and len(inner) == 4 and isinstance(inner[0], bytes):
            if inner[0]:
                errs.extend("protected header: " + e for e in check(inner[0]))
    except Exception:
        pass
    return errs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases")
    ap.add_argument("--hex")
    a = ap.parse_args()
    if a.hex:
        errs = check(bytes.fromhex(a.hex))
        print("REJECT: %s" % "; ".join(errs) if errs else "ACCEPT")
        return 1 if errs else 0
    if not a.cases:
        print("usage: cbor_preferred.py --cases <cases.json> | --hex <hex>")
        return 2
    import os
    cases = json.load(open(a.cases, encoding="utf-8"))
    base = os.path.dirname(os.path.abspath(a.cases))
    agreed = disagreed = 0
    missing = 0
    for c in cases:
        want = c.get("python", "accept")
        companion = os.path.join(base, c["name"] + ".cose")
        if os.path.exists(companion):
            data = open(companion, "rb").read()
        else:
            data = bytes.fromhex(c["protected"])
            # Several `outer-*` cases carry no mutation in cases.json: their bytes live in a
            # companion .cose file. Judging them against the unmutated protected header scores
            # them as if our verifier accepted something it never saw.
            if c["name"].startswith("outer-"):
                print("  skip %-34s no companion .cose for this case" % c["name"])
                missing += 1
                continue
        errs = check(data)
        got = "reject" if errs else "accept"
        ok = got == want
        if ok:
            agreed += 1
        else:
            disagreed += 1
            print("  FAIL %-34s expected=%-6s got=%-6s %s" % (
                c["name"], want, got, ("; ".join(errs))[:70]))
    print("%d case(s): %d agreed, %d disagreed, %d unjudged (no input bytes)"
          % (len(cases), agreed, disagreed, missing))
    return 1 if disagreed else 0


if __name__ == "__main__":
    sys.exit(main())
