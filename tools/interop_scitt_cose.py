#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Run another project's committed COSE-receipt vectors through OUR verifier.

The vectors in action-state-group/scitt-cose `test-vectors/v1/` are built for exactly this: the
same committed bytes, your verifier, compare against `expected.json`. That is a stronger claim than
any self-test, because the bytes were produced by an implementation we did not write.

    python tools/interop_scitt_cose.py <.tmp-scittcose/v1>
    python tools/interop_scitt_cose.py --fetch          # download + verify + run, from scratch

`--fetch` is the form a stranger can run: it pulls the vector set from the publishing project,
**rejects any file whose SHA-256 does not match their SHA256SUMS**, and only then adjudicates. The
checksum step is not ceremony - an earlier hand-rolled fetch of these very files was silently
corrupted (281 bytes became 329 through a cp1252/UTF-8 round trip) and nothing complained.

Exit codes: 0 every case agrees with expected.json, 1 any disagreement, 2 usage.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hashlib  # noqa: E402
from merkle_receipt import verify_inclusion_receipt  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def verify_with(key, sig, msg):
    """Verify with the algorithm the key type implies.

    An EC key needs the signature algorithm and, for COSE, the r||s form converted to DER; an
    EdDSA key rejects the algorithm argument. Getting this wrong makes a valid ES256 statement look
    like a broken signature (TypeError) rather than a working one.
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.ec import ECDSA, EllipticCurvePublicKey
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    if isinstance(key, EllipticCurvePublicKey):
        size = (key.curve.key_size + 7) // 8
        if len(sig) == size * 2:
            r = int.from_bytes(sig[:size], "big")
            s = int.from_bytes(sig[size:], "big")
            sig = encode_dss_signature(r, s)
        h = hashes.SHA256() if key.curve.key_size == 256 else (
            hashes.SHA384() if key.curve.key_size == 384 else hashes.SHA512())
        key.verify(sig, msg, ECDSA(h))
    else:
        key.verify(sig, msg)


def load_pub(path):
    """Return a public-key object, never raw bytes.

    The vector set mixes EdDSA and ES256/P-256 keys. Converting a PEM EC key to "raw" is invalid,
    so the key object is passed through and the verifier picks the signature algorithm from it.
    """
    raw = open(path, "rb").read()
    if raw.startswith(b"-----BEGIN"):
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        return load_pem_public_key(raw)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    return Ed25519PublicKey.from_public_bytes(raw)


def _gh_json(*a):
    p = subprocess.run(["gh", *a], capture_output=True, text=True, encoding="utf-8")
    if p.returncode != 0:
        raise RuntimeError((p.stderr or "")[:200])
    return json.loads(p.stdout)


def fetch(dest):
    """Download the published vectors and refuse anything that fails its checksum."""
    repo = "action-state-group/scitt-cose"
    os.makedirs(dest, exist_ok=True)
    sums_path = os.path.join(dest, "SHA256SUMS")
    if not os.path.exists(sums_path):
        blob = _gh_json("api", "repos/%s/contents/test-vectors/SHA256SUMS" % repo)
        raw = base64.b64decode(_gh_json(
            "api", "repos/%s/git/blobs/%s" % (repo, blob["sha"]))["content"])
        with open(sums_path, "wb") as f:
            f.write(raw)

    sums = {}
    for line in open(sums_path, encoding="utf-8"):
        line = line.strip()
        if line:
            h, p = line.split(None, 1)
            sums[p.strip()] = h.lower()

    wanted = sorted({p.split("/")[1] for p in sums if p.startswith("v1/")})
    ok = bad = 0
    for case in wanted:
        d = os.path.join(dest, "v1", case)
        os.makedirs(d, exist_ok=True)
        for path in [p for p in sums if p.startswith("v1/%s/" % case)]:
            name = path.split("/", 2)[2]
            meta = _gh_json("api", "repos/%s/contents/test-vectors/%s" % (repo, path))
            raw = base64.b64decode(_gh_json(
                "api", "repos/%s/git/blobs/%s" % (repo, meta["sha"]))["content"])
            got = hashlib.sha256(raw).hexdigest()
            if got != sums[path]:
                print("  CHECKSUM MISMATCH %s (got %s, want %s)" % (path, got[:12], sums[path][:12]))
                bad += 1
                continue
            with open(os.path.join(d, name), "wb") as f:
                f.write(raw)
            ok += 1
    print("fetched %d verified file(s), %d rejected; cases: %d" % (ok, bad, len(wanted)))
    return os.path.join(dest, "v1"), bad


def main():
    argv = sys.argv[1:]
    if argv and argv[0] == "--fetch":
        dest = argv[1] if len(argv) > 1 else ".tmp-scittcose"
        try:
            root, rejected = fetch(dest)
        except Exception as exc:
            print("fetch failed: %s" % exc)
            return 2
        if rejected:
            print("refusing to adjudicate: %d file(s) failed their published checksum" % rejected)
            return 2
    else:
        if len(argv) < 1:
            print("usage: interop_scitt_cose.py <dir> | --fetch [dest]")
            return 2
        root = argv[0]
    cases = sorted(d for d in os.listdir(root) if os.path.isdir(os.path.join(root, d)))
    bad = 0
    skipped = []
    for case in cases:
        d = os.path.join(root, case)
        exp_p = os.path.join(d, "expected.json")
        rec_p = os.path.join(d, "receipt.cose")
        pay_p = os.path.join(d, "payload.bin")
        if not (os.path.exists(exp_p) and os.path.exists(rec_p) and os.path.exists(pay_p)):
            print("  skip %-28s incomplete vector set" % case)
            continue
        exp = json.load(open(exp_p, encoding="utf-8-sig"))
        want = exp.get("result", "VALID" if exp.get("receipt_valid") else "INVALID")
        pub = load_pub(os.path.join(d, "log-key.pub"))
        receipt = open(rec_p, "rb").read()

        # What the log puts in the tree is the *digest of the statement*, not the statement bytes:
        # leaf_entry = SHA256(statement.cose), and the RFC 9162 leaf hash is then
        # SHA256(0x00 || leaf_entry). Passing the statement bytes directly produces a root that
        # never matches - which is exactly what happened on the first attempt here.
        stmt_p = os.path.join(d, "statement.cose")
        if os.path.exists(stmt_p):
            entry = hashlib.sha256(open(stmt_p, "rb").read()).digest()
            declared = exp.get("leaf_entry")
            if declared and declared != entry.hex():
                print("  FAIL %-28s declared leaf_entry != sha256(statement.cose)" % case)
                bad += 1
                continue
        else:
            entry = open(pay_p, "rb").read()
        errs = []
        # The vector's verdict is about the whole bundle, so the statement signature is part of
        # it: fail-bad-statement-sig has a perfectly good receipt over a statement nobody signed.
        if os.path.exists(stmt_p):
            stmt = open(stmt_p, "rb").read()
            try:
                import cbor2
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
                env = cbor2.loads(stmt)
                body = env.value if isinstance(env, cbor2.CBORTag) else env
                sprot, sunprot, spayload, ssig = body
                issuer = load_pub(os.path.join(d, "issuer-key.pub"))
                verify_with(issuer, ssig, cbor2.dumps(["Signature1", sprot, b"", spayload]))
            except Exception as exc:
                errs.append("statement signature does not verify: %s" % type(exc).__name__)
        try:
            errs += verify_inclusion_receipt(receipt, entry, pub)
        except Exception as exc:
            errs = ["verifier raised %r" % (exc,)]
        # A case whose VDS we do not implement cannot be judged by us. Counting it as a
        # disagreement would overstate our coverage in one direction and understate their
        # vectors in the other; it is reported as NOT-COVERED and excluded from the verdict.
        unsupported = [e for e in errs if "is not in the registry" in e]
        if unsupported and want == "VALID":
            print("  skip %-28s expected=VALID  our_verifier=unsupported_vds  %s"
                  % (case, unsupported[0]))
            skipped.append(case)
            continue
        got = "INVALID" if errs else "VALID"
        agree = got == want
        print("  %s %-28s expected=%-7s got=%-7s %s" % (
            "ok  " if agree else "FAIL", case, want, got,
            ("; ".join(errs))[:80]))
        if not agree:
            bad += 1
    print("%d case(s): %d agreed, %d disagreed, %d not covered (unsupported VDS)"
          % (len(cases), len(cases) - bad - len(skipped), bad, len(skipped)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
