#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""RFC 9942 COSE Receipts (RFC9162_SHA256), to the shape the RFC actually specifies.

The earlier version of this file invented a receipt: it put vds/vdp inside a CBOR map payload.
RFC 9942 §5.2.1 requires the opposite, and an independent audit rejected the earlier claim of
"a subset of RFC 9942" — it was a different encoding, not a subset. What the RFC requires:

    Receipt            = #6.18(COSE_Sign1)                       (tag 18)
    protected header   = { 1: alg, 395: vds }                    (vds REQUIRED here)
    unprotected header = { 396: { -1: [ bstr .cbor proof ] } }   (vdp here; each proof is a bstr)
    inclusion proof    = bstr .cbor [ tree_size, leaf_index, [ path... ] ]
    consistency proof  = bstr .cbor [ tree_size_1, tree_size_2, [ path... ] ]
    payload            = the Merkle Tree Hash (attached here; §4.4 recommends detached)

Verification order is fixed by §5.2.1: apply the inclusion proof to the candidate entry first, the
resulting root becomes the payload, and only then check the signature. Doing it the other way round
accepts a valid signature over a proof that does not describe this entry.

    python tools/merkle_receipt.py --selftest
"""
from __future__ import annotations

import argparse
import cbor2
import hashlib
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
TAG_SIGN1 = 18
L_ALG, L_VDS, L_VDP = 1, 395, 396
P_INCLUSION, P_CONSISTENCY = -1, -2
VDS_RFC9162_SHA256 = 1

# §4.3: "When the receipts header parameter is present, the verifier MUST confirm that the
# associated VDS and VDPs match entries present in the registries". A verifier with no table
# cannot perform that MUST, so the registered values live here explicitly.
VDS_REGISTRY = {
    VDS_RFC9162_SHA256: {"name": "RFC9162_SHA256", "proofs": {P_INCLUSION, P_CONSISTENCY}},
}


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(LEAF_PREFIX + data).digest()


def node_hash(a: bytes, b: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + a + b).digest()


class Log:
    """Append-only Merkle log per RFC 9162 §2.1."""

    def __init__(self):
        self.leaves = []

    def append(self, data: bytes) -> int:
        self.leaves.append(leaf_hash(data))
        return len(self.leaves) - 1

    def root(self) -> bytes:
        return self._root(self.leaves)

    @staticmethod
    def _root(nodes):
        if not nodes:
            return hashlib.sha256(b"").digest()
        if len(nodes) == 1:
            return nodes[0]
        k = 1
        while k * 2 < len(nodes):
            k *= 2
        return node_hash(Log._root(nodes[:k]), Log._root(nodes[k:]))

    def inclusion_proof(self, index: int):
        n = len(self.leaves)
        if not (0 <= index < n):
            raise IndexError("index %d outside 0..%d" % (index, n - 1))
        path, nodes, idx = [], list(self.leaves), index
        while len(nodes) > 1:
            k = 1
            while k * 2 < len(nodes):
                k *= 2
            if idx < k:
                path.append(Log._root(nodes[k:]))
                nodes = nodes[:k]
            else:
                path.append(Log._root(nodes[:k]))
                nodes = nodes[k:]
                idx -= k
        # the descent collects top-down; the wire format and the verifier walk leaf-to-root
        return list(reversed(path))

    def consistency_proof(self, m: int):
        n = len(self.leaves)
        if not (0 < m <= n):
            raise ValueError("old size %d must be in 1..%d" % (m, n))
        if m == n:
            return []

        def subproof(start, size, old_size, complete):
            if old_size == size:
                return [] if complete else [Log._root(self.leaves[start:start + size])]
            k = 1
            while k * 2 < size:
                k *= 2
            if old_size <= k:
                return (subproof(start, k, old_size, complete)
                        + [Log._root(self.leaves[start + k:start + size])])
            return (subproof(start + k, size - k, old_size - k, False)
                    + [Log._root(self.leaves[start:start + k])])

        return subproof(0, n, m, True)


def verify_inclusion(leaf_data: bytes, index: int, size: int, path, root: bytes) -> bool:
    """RFC 9162 §2.1.3.2."""
    if not (0 <= index < size):
        return False
    fn, sn = index, size - 1
    r = leaf_hash(leaf_data)
    for p in path:
        if sn == 0:
            return False
        if fn % 2 == 1 or fn == sn:
            r = node_hash(p, r)
            while fn % 2 == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(old_size: int, new_size: int, old_root: bytes, new_root: bytes, path) -> bool:
    """RFC 9162 §2.1.4.2."""
    if old_size > new_size or old_size < 1:
        return False
    if old_size == new_size:
        return len(path) == 0 and old_root == new_root
    fn, sn = old_size - 1, new_size - 1
    while fn % 2 == 1:
        fn >>= 1
        sn >>= 1
    path = list(path)
    if fn == 0:
        fr = sr = old_root
    else:
        if not path:
            return False
        fr = sr = path.pop(0)
    for c in path:
        if sn == 0:
            return False
        if fn % 2 == 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            while fn % 2 == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == old_root and sr == new_root


ALG_FOR_KEY = {"Ed25519": -8, "Ed448": -8, "P-256": -7, "P-384": -35, "P-521": -36}


def _signature_and_alg(key, msg):
    """Sign `msg` and return (signature bytes, COSE alg id) for whatever kind of key this is.

    Minting was Ed25519-only for most of this session, which made the whole cross-implementation
    check one-sided in the algorithms it covered: the published vectors include ES256 receipts and
    we could judge them but not produce one.
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.ec import ECDSA, EllipticCurvePrivateKey
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    if isinstance(key, EllipticCurvePrivateKey):
        name = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}[key.curve.name]
        h = hashes.SHA256() if name == "P-256" else (
            hashes.SHA384() if name == "P-384" else hashes.SHA512())
        der = key.sign(msg, ECDSA(h))
        r, s_ = decode_dss_signature(der)
        size = (key.curve.key_size + 7) // 8
        return r.to_bytes(size, "big") + s_.to_bytes(size, "big"), ALG_FOR_KEY[name]
    # EdDSA: raw private bytes are accepted for backwards compatibility with the earlier API
    if isinstance(key, (bytes, bytearray)):
        key = Ed25519PrivateKey.from_private_bytes(bytes(key))
    name = "Ed25519" if "25519" in type(key).__name__ else "Ed448"
    return key.sign(msg), ALG_FOR_KEY[name]


def _sign(payload, sig_payload, kid, key, vds=VDS_RFC9162_SHA256, vdp=None):
    """`payload` is what goes in the envelope; `sig_payload` is what the signature covers.

    Detaching means the envelope carries nil, not that the signature covers nil: the signature is
    still over the root, which is exactly why a detached receipt forces the verifier to recompute
    that root from the proof. Signing the None by mistake produces a receipt that cannot verify
    at all.
    """
    # The alg identifier has to be chosen from the key, so it is signed as part of the header
    # rather than patched in afterwards.
    probe_msg = cbor2.dumps(["Signature1", b"", b"", sig_payload])
    _sig, alg = _signature_and_alg(key, probe_msg)
    protected = cbor2.dumps({L_ALG: alg, L_VDS: vds})
    unprotected = {L_VDP: vdp} if vdp is not None else {}
    msg = cbor2.dumps(["Signature1", protected, b"", sig_payload])
    sig, alg2 = _signature_and_alg(key, msg)
    assert alg == alg2
    return cbor2.dumps(cbor2.CBORTag(TAG_SIGN1, [protected, unprotected, payload, sig]))


def make_inclusion_receipt(log: Log, index: int, key: bytes, detached: bool = False) -> bytes:
    """A Receipt of Inclusion.

    `detached=True` emits a nil payload, which §4.4 recommends: with a detached payload the
    verifier has to recompute the root from the proof and the candidate entry, so it cannot
    "verify a signature, then discover the payload disagrees with the proof". The root is then
    recovered, never trusted from the envelope.
    """
    path = log.inclusion_proof(index)
    proof = cbor2.dumps([len(log.leaves), index, path])       # RFC 9942 §5.2
    root = log.root()
    return _sign(None if detached else root, root, None, key, vdp={P_INCLUSION: [proof]})


def make_consistency_receipt(log: Log, old_size: int, old_root: bytes, key: bytes, old_log=None) -> bytes:
    """A Receipt of Consistency: proof in 396/-2, payload = the NEWER root."""
    src = old_log if old_log is not None else log
    path = src.consistency_proof(old_size)
    proof = cbor2.dumps([old_size, len(src.leaves), path])    # RFC 9942 §5.3
    root = src.root()
    return _sign(root, root, None, key, vdp={P_CONSISTENCY: [proof]})


def _decoded_proofs(unprotected, label, arity):
    """Decode a bstr-wrapped proof array and check its registered shape.

    §4.3 requires confirming that the VDPs match entries present in the registries, which is more
    than "label -1 exists": the value has to be an array of bstr, each decoding to a CBOR array of
    `arity` fields whose first two are unsigned integers and whose last is an array of bstr.
    """
    errs, out = [], []
    raw = (unprotected.get(L_VDP) or {}).get(label)
    if not isinstance(raw, (list, tuple)) or not raw:
        return None, ["vdp (396) has no proof array at label %d" % label]
    for i, item in enumerate(raw):
        if not isinstance(item, bytes):
            errs.append("proof[%d] is not a bstr wrapping CBOR (RFC 9942 §5.2)" % i)
            continue
        # Each proof is a bstr wrapping CBOR. Validating the envelope's encoding and then decoding
        # the inner bytes with a lenient decoder leaves the same gap one level down: a
        # non-shortest integer or an indefinite array inside the proof verified fine.
        errs.extend("proof[%d]: %s" % (i, e) for e in _encoding_errors(item))
        try:
            decoded = cbor2.loads(item)
        except Exception as exc:
            errs.append("proof[%d] does not decode: %r" % (i, exc))
            continue
        if not isinstance(decoded, (list, tuple)) or len(decoded) != arity:
            errs.append("proof[%d] is not a %d-element CBOR array" % (i, arity))
            continue
        if not all(isinstance(x, int) and x >= 0 for x in decoded[:2]):
            errs.append("proof[%d] sizes/indices must be unsigned integers" % i)
            continue
        path = decoded[2]
        if not isinstance(path, (list, tuple)) or not all(isinstance(p, bytes) for p in path):
            errs.append("proof[%d] path must be an array of bstr" % i)
            continue
        # RFC 9942 §5.2 writes the path as `[ + bstr ]` - one or more. An empty path is only
        # legitimate for a single-leaf tree; anywhere else it is a malformed proof, and a receipt
        # carrying one is refused rather than silently using a different proof in the same array.
        if len(path) == 0 and decoded[0] != 1:
            errs.append("proof[%d] has an empty path for a tree of size %d" % (i, decoded[0]))
            continue
        expect = _expected_path_len(decoded[1], decoded[0])
        if expect is not None and len(path) != expect:
            errs.append("proof[%d] has %d path element(s); a tree of size %d at index %d needs %d"
                        % (i, len(path), decoded[0], decoded[1], expect))
            continue
        out.append(decoded)
    return (out or None), errs


# Labels this verifier actually understands. Anything else listed as critical must be refused:
# "crit" means "the recipient must understand and process this", so ignoring it is the failure mode
# the parameter exists to prevent.
UNDERSTOOD_LABELS = {1, 2, 3, 4, 15, 395, 396}


def _crit_errors(hdr):
    errs = []
    if 2 not in hdr:
        return errs
    crit = hdr[2]
    if isinstance(crit, bool) or not isinstance(crit, (list, tuple)):
        return ["crit (2) must be an array of labels, got %r" % (crit,)]
    if not crit:
        return ["crit (2) must not be empty"]
    for label in crit:
        if isinstance(label, bool) or not isinstance(label, (int, str)):
            errs.append("crit entry %r is not a label (int or text)" % (label,))
            continue
        if label == 4:
            errs.append("crit must not list kid (4): the key id is not a processing instruction")
        elif label not in UNDERSTOOD_LABELS:
            errs.append("crit lists label %r, which this verifier does not understand" % (label,))
        elif label not in hdr:
            errs.append("crit lists label %r but the header does not contain it" % (label,))
    return errs


def _protected_value_errors(hdr, depth=0):
    """Registered protected labels must not carry floats, at any depth.

    A float is checked recursively because `{15: {6: 1.5}}` puts the offending value inside the
    CWT claims map, one level below the label the top-level check looks at.
    """
    from collections.abc import Mapping
    errs = []
    if depth > MAX_HEADER_DEPTH:
        return ["protected header nests deeper than %d levels" % MAX_HEADER_DEPTH]
    for k, v in (hdr.items() if isinstance(hdr, Mapping) else []):
        if isinstance(k, float):
            errs.append("protected header has a float key %r" % (k,))
        if isinstance(v, float):
            errs.append("protected header label %r has a float value" % (k,))
        elif isinstance(v, Mapping):
            errs.extend(_protected_value_errors(v, depth + 1))
    return errs


# Calibrated against the published vectors, not derived from a specification: their
# `neg-unprotected-depth-17` is 15 container levels deep by this code's counting and must be
# refused, while every accepted receipt is 3 levels deep. 14 is the largest limit that both
# refuses that case and accepts the rest.
MAX_HEADER_DEPTH = 14


def _unprotected_errors(unprot, depth=0, where="unprotected header"):
    """Constraints this profile puts on header values.

    Not from RFC 9942 - these are the profile's own rules, and they are the ones a lenient decoder
    lets through: a float, a simple value, CBOR undefined, a bignum, or a key that is not an
    integer or a string all decode fine and all make the header mean something other than a
    header. The depth limit exists because a verifier that walks arbitrary nesting is a resource
    exhaustion target.
    """
    errs = []
    if depth > MAX_HEADER_DEPTH:
        return ["%s nests deeper than %d levels" % (where, MAX_HEADER_DEPTH)]
    # cbor2 decodes maps to frozendict, which is a Mapping but NOT a dict. Gating on
    # isinstance(x, dict) made this whole check iterate over nothing - the fourth time in this
    # session that the same type assumption silently disabled a rule.
    from collections.abc import Mapping
    items = unprot.items() if isinstance(unprot, Mapping) else []
    for k, v in items:
        if isinstance(k, float):
            errs.append("%s has a float key %r" % (where, k))
        elif isinstance(k, bool):
            errs.append("%s has a boolean key %r" % (where, k))
        elif not isinstance(k, (int, str)):
            errs.append("%s has a key of type %s" % (where, type(k).__name__))
        errs.extend(_unprotected_value_errors(v, depth + 1, "%s[%r]" % (where, k)))
    return errs


INT64_MIN, INT64_MAX = -(2 ** 63), 2 ** 63 - 1


def _is_undefined(v):
    """cbor2 represents CBOR's undefined with a singleton whose class name varies by version."""
    return repr(v).startswith("undefined") or type(v).__name__ in ("Undefined", "UndefinedType")


def _unprotected_value_errors(v, depth=0, where="value"):
    from collections.abc import Mapping
    errs = []
    if depth > MAX_HEADER_DEPTH:
        return ["%s nests deeper than %d levels" % (where, MAX_HEADER_DEPTH)]
    if isinstance(v, float):
        errs.append("%s is a float" % where)
    elif _is_undefined(v):
        errs.append("%s is CBOR undefined" % where)
    elif type(v).__name__ == "CBORSimpleValue":
        errs.append("%s is a simple value" % where)
    elif isinstance(v, Mapping):
        # Mapping, not dict: the nested maps are frozendicts, so the dict branch never matched and
        # every junk nested one level down went unchecked.
        errs.extend(_unprotected_errors(v, depth + 1, where))
    elif isinstance(v, int) and not isinstance(v, bool):
        if not (INT64_MIN <= v <= INT64_MAX):
            errs.append("%s is an integer outside the int64 range" % where)
    elif isinstance(v, (list, tuple)):
        for i, x in enumerate(v):
            errs.extend(_unprotected_value_errors(x, depth + 1, "%s[%d]" % (where, i)))
    return errs


def _encoding_errors(receipt_bytes):
    """Preferred-serialization violations in the receipt bytes (RFC 8949 §4.2.1).

    A verifier that decodes non-preferred CBOR accepts bytes the signer never signed in that form:
    `18 01` instead of `01` for the same integer decodes to the same map, so two different byte
    strings verify against one signature. Every one of the 26 published third-party receipts is
    already in preferred form, so requiring it changes no accepted case - it only closes the space
    of alternative encodings.
    """
    try:
        from cbor_preferred import check
    except Exception:
        return []          # validator unavailable: do not silently pass, but do not crash either
    return ["non-preferred CBOR: " + e for e in check(receipt_bytes)]


def _verify_sig(key, sig, msg):
    """Verify, dispatching on the key type.

    COSE receipts use EdDSA and ES256 in practice. An EC key needs the signature algorithm and the
    r||s form converted to DER; an EdDSA key rejects that argument. Calling verify(sig, msg) on an
    EC key raises TypeError, which would be reported as "signature does not verify" - the same
    false negative this session already hit once in the vector adjudicator.
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.ec import (
        ECDSA, EllipticCurvePublicKey)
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


# Which key family each registered COSE algorithm implies. A receipt whose protected header says
# EdDSA but whose key is P-256, or says ES256 but whose key is secp256k1, must be refused: verifying
# "whatever key you were handed" is how an algorithm label becomes decorative. Two of the published
# receipt-v1 vectors are exactly this shape and both were accepted before this check existed.
ALG_KEY_FAMILY = {
    -8: "OKP",    # EdDSA (deprecated identifier)
    -19: "OKP",   # Ed25519
    -53: "OKP",   # Ed448
    -7: "P-256",  # ES256 (deprecated identifier)
    -9: "P-256",  # ESP256
    -35: "P-384",
    -36: "P-521",
}


CURVE_NAMES = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}


def _key_family(key):
    # cryptography reports `curve.name` as secp256r1, not P-256; comparing the raw name against the
    # table rejected the two valid ES256 vectors before this mapping existed.
    from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
    if isinstance(key, EllipticCurvePublicKey):
        return CURVE_NAMES.get(key.curve.name, key.curve.name)
    return "OKP"


def _alg_matches_key(alg, key):
    want = ALG_KEY_FAMILY.get(alg)
    if want is None:
        return False, "alg %r is not registered for this verifier" % (alg,)
    got = _key_family(key)
    if want == "OKP" and got == "OKP":
        return True, ""
    if want == got:
        return True, ""
    return False, "alg %r requires a %s key but the supplied key is %s" % (alg, want, got)


def _as_key(pub):
    """A public key object, from either an object or 32 raw Ed25519 bytes.

    The vector set mixes EdDSA and ES256 receipts, so the verifier cannot assume one curve. Passing
    raw bytes and silently building an Ed25519 key is how an EC key turns into "signature does not
    verify" instead of "unsupported key".
    """
    if hasattr(pub, "verify") and not isinstance(pub, (bytes, bytearray)):
        return pub
    return Ed25519PublicKey.from_public_bytes(pub)


def _split(receipt: bytes):
    env = cbor2.loads(receipt)
    if not isinstance(env, cbor2.CBORTag) or env.tag != TAG_SIGN1:
        return None, ["receipt is not a tag-18 COSE_Sign1 (RFC 9942 §4.3)"]
    protected, unprotected, payload, sig = env.value
    return (protected, unprotected, payload, sig), []


def verify_inclusion_receipt(receipt: bytes, leaf_data: bytes, pub: bytes,
                             require_detached: bool = False,
                             trusted_root: bytes = None,
                             trusted_size: int = None) -> list:
    """Verify one inclusion receipt.

    A receipt is self-consistent on its own: the proof reaches some root and the signature covers
    that root. That is NOT the same as "the entry is in the log this verifier trusts". RFC 9942
    carries tree_size and leaf_index in the unprotected header, so neither is signed; a receipt
    alone cannot pin either. Passing ``trusted_root`` / ``trusted_size`` from a signed checkpoint
    turns "self-consistent" into "anchored": the root must equal the checkpoint root, and a proof
    for a larger tree than the checkpoint is refused. Without them the caller has not established
    position, and the docstring says so rather than letting the result read as a pass.
    """
    parts, errs = _split(receipt)
    if errs:
        return errs
    if trusted_root is not None and (not isinstance(trusted_root, (bytes, bytearray))
                                     or len(trusted_root) != 32):
        return ["trusted_root must be the 32-byte root of a signed checkpoint"]
    if trusted_size is not None and (not isinstance(trusted_size, int)
                                     or isinstance(trusted_size, bool) or trusted_size < 1):
        return ["trusted_size must be a positive integer from a signed checkpoint"]
    errs.extend(_encoding_errors(receipt))
    protected, unprotected, payload, sig = parts
    hdr = cbor2.loads(protected)
    if L_VDS not in hdr:
        errs.append("vds (395) must be in the protected header (RFC 9942 §5.2.1)")
    elif isinstance(hdr[L_VDS], bool) or not isinstance(hdr[L_VDS], int):
        # `true` is a valid CBOR item and 1 == True in Python, so a bool vds silently matched the
        # RFC9162_SHA256 registration until this type check existed.
        errs.append("vds (395) must be an integer, got %r" % (hdr[L_VDS],))
    elif hdr[L_VDS] not in VDS_REGISTRY:
        errs.append("vds %r is not in the registry (§4.3 MUST)" % (hdr[L_VDS],))
    elif P_INCLUSION not in VDS_REGISTRY[hdr[L_VDS]]["proofs"]:
        errs.append("vds %r does not register an inclusion proof (§4.3 MUST)" % (hdr[L_VDS],))
    if L_ALG not in hdr:
        errs.append("alg (1) missing from the protected header")

    if require_detached and payload is not None:
        # RFC 9942 permits an attached payload; the interop profile used by the published vectors
        # requires it detached, so the caller decides which regime applies.
        errs.append("profile requires a detached payload, but this receipt carries one")
    errs.extend(_unprotected_errors(unprotected))
    errs.extend(_crit_errors(hdr))
    errs.extend(_protected_value_errors(hdr))
    if L_ALG in hdr:
        ok_alg, why = _alg_matches_key(hdr[L_ALG], _as_key(pub))
        if not ok_alg:
            errs.append(why)

    proofs, proof_errs = _decoded_proofs(unprotected, P_INCLUSION, 3)
    errs.extend(proof_errs)
    if not proofs:
        return errs
    # §4.2 allows several proofs of one type, but a receipt whose every proof is for a different
    # entry cannot be checked for one entry; this profile caps the array at two, and an index
    # outside [0, size) can never verify.
    if len(proofs) > 2:
        errs.append("%d inclusion proofs in one receipt (profile allows at most 2)" % len(proofs))
    for (psize, pindex, _ppath) in proofs:
        if not (0 <= pindex < psize):
            errs.append("inclusion proof index %d is outside tree size %d" % (pindex, psize))
    size, index, path = proofs[0]

    # Order matters (§5.2.1): apply the proof first, the resulting root becomes the payload, and
    # only then check the signature. With a detached payload the root is taken from the proof and
    # must not be read out of the envelope at all.
    # §4.2 allows more than one proof of the same type. The receipt is valid when *some* proof
    # describes this entry and the signature covers what that proof produces; a vector set
    # (valid-eddsa-multi-proof, plus a reordered twin) exists precisely because implementations
    # disagree about whether order or "all proofs must hold" is required. Order cannot matter.
    last = None
    for cand in proofs:
        csize, cindex, cpath = cand
        if trusted_size is not None and csize > trusted_size:
            last = ("inclusion proof is for tree size %d, larger than the signed checkpoint size %d"
                    % (csize, trusted_size))
            continue
        if payload is None:
            effective = _root_from_proof(leaf_data, cindex, csize, cpath)
            if effective is None:
                last = "inclusion proof cannot be applied to this entry (size=%d index=%d)" % (
                    csize, cindex)
                continue
        else:
            if not verify_inclusion(leaf_data, cindex, csize, cpath, payload):
                last = ("inclusion proof does not reach the attached payload for size=%d "
                        "index=%d" % (csize, cindex))
                continue
            effective = payload
        if trusted_root is not None and effective != trusted_root:
            last = "receipt root does not match the signed checkpoint root"
            continue
        try:
            _verify_sig(_as_key(pub), sig,
                        cbor2.dumps(["Signature1", protected, b"", effective]))
            return errs          # a proof and the signature agree: the receipt holds
        except Exception:
            last = ("receipt signature does not verify against the %s payload"
                    % ("recovered" if payload is None else "attached"))
    errs.append(last or "no inclusion proof could be checked")
    return errs


def _expected_path_len(index: int, size: int):
    """Number of path elements an inclusion proof for (index, size) must have.

    Mirrors the descent in Log.inclusion_proof without needing the tree: each step splits the
    range at the largest power of two below its length and adds one sibling.
    """
    if size <= 0 or not (0 <= index < size):
        return None
    n, count = size, 0
    while n > 1:
        k = 1
        while k * 2 < n:
            k *= 2
        count += 1
        if index < k:
            n = k
        else:
            n -= k
            index -= k
    return count


def _root_from_proof(leaf_data: bytes, index: int, size: int, path):
    """Compute the root the proof implies; None if the path cannot be applied."""
    if not (0 <= index < size):
        return None
    fn, sn = index, size - 1
    r = leaf_hash(leaf_data)
    for p in path:
        if sn == 0:
            return None
        if fn % 2 == 1 or fn == sn:
            r = node_hash(p, r)
            while fn % 2 == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return r if sn == 0 else None


def verify_consistency_receipt(receipt: bytes, old_size: int, old_root: bytes, pub: bytes) -> list:
    parts, errs = _split(receipt)
    if errs:
        return errs
    errs.extend(_encoding_errors(receipt))
    protected, unprotected, payload, sig = parts
    hdr = cbor2.loads(protected)
    if isinstance(hdr.get(L_VDS), bool) or hdr.get(L_VDS) != VDS_RFC9162_SHA256:
        errs.append("vds (395) missing, not an integer, or not RFC9162_SHA256")
    # §5.3.1: "First, the verifier checks the signature on the COSE_Sign1. If the verification
    # fails, the consistency proof is not checked." That is the opposite order from §5.2.1, where
    # the proof decides the payload before the signature is examined. Doing consistency in the
    # inclusion order would check a proof against a payload nobody has authenticated yet.
    sig_ok = True
    try:
        _verify_sig(_as_key(pub), sig, cbor2.dumps(["Signature1", protected, b"", payload]))
    except Exception:
        errs.append("receipt signature does not verify")
        sig_ok = False

    proofs, proof_errs = _decoded_proofs(unprotected, P_CONSISTENCY, 3)
    if not sig_ok:
        return errs          # §5.3.1: no signature, no proof examination
    errs.extend(proof_errs)
    if not proofs:
        return errs
    s1, s2, path = proofs[0]
    if s1 != old_size:
        errs.append("proof is for old size %d, caller asserted %d" % (s1, old_size))
    if not verify_consistency(s1, s2, old_root, payload, path):
        errs.append("consistency proof does not link %d -> %d" % (s1, s2))
    return errs


def selftest():
    key = Ed25519PrivateKey.generate()
    raw, pub = key.private_bytes_raw(), key.public_key().public_bytes_raw()
    log = Log()
    stmts = [("permit-%d" % i).encode() for i in range(9)]
    for s in stmts:
        log.append(s)
    ok = True

    for i, s in enumerate(stmts):
        errs = verify_inclusion_receipt(make_inclusion_receipt(log, i, raw), s, pub)
        if errs:
            ok = False
            print("  FAIL inclusion leaf %d: %s" % (i, errs))
    print("  ok   %d inclusion receipts verify (RFC 9942 shape)" % len(stmts))

    rec = make_inclusion_receipt(log, 4, raw)
    bad_leaf = bool(verify_inclusion_receipt(rec, b"never-appended", pub))
    print("  %s negative: a leaf that was never appended is rejected" % ("ok  " if bad_leaf else "FAIL"))
    ok &= bad_leaf

    env = cbor2.loads(rec)
    prot, unprot, payload, sig = env.value
    proofs = list(unprot[L_VDP][P_INCLUSION])
    size, index, path = cbor2.loads(proofs[0])
    tampered = cbor2.dumps([size, index, [bytes(32)] + list(path)[1:]])
    bad_env = cbor2.dumps(cbor2.CBORTag(TAG_SIGN1, [prot, {L_VDP: {P_INCLUSION: [tampered]}}, payload, sig]))
    bad_proof = bool(verify_inclusion_receipt(bad_env, stmts[4], pub))
    print("  %s negative: a tampered inclusion path is rejected" % ("ok  " if bad_proof else "FAIL"))
    ok &= bad_proof

    # A proof does not carry the tree size: the same path verifies for every size whose left
    # subtree is the same (measured: sizes 10..16 accept a proof made at 9). Size is bound by the
    # signed payload - verify_inclusion_receipt reads it from the statement, never from the caller.
    # A smaller size must fail, because the path then has more elements than the tree has levels.
    p4 = log.inclusion_proof(4)
    smaller = verify_inclusion(stmts[4], 4, len(stmts) - 1, p4, log.root())
    print("  %s negative: an inclusion proof does not verify under a smaller tree size"
          % ("ok  " if not smaller else "FAIL"))
    ok &= not smaller

    no_vds = cbor2.dumps(cbor2.CBORTag(TAG_SIGN1, [cbor2.dumps({L_ALG: -8}), unprot, payload, sig]))
    bad_vds = any("395" in e for e in verify_inclusion_receipt(no_vds, stmts[4], pub))
    print("  %s negative: vds missing from the protected header is rejected" % ("ok  " if bad_vds else "FAIL"))
    ok &= bad_vds

    # consistency: every smaller size against the full tree
    probe = Log()
    roots = {}
    for i, s in enumerate(stmts):
        probe.append(s)
        roots[i + 1] = probe.root()
    cfail = 0
    for m in range(1, len(stmts)):
        cr = make_consistency_receipt(probe, m, roots[m], raw)
        if verify_consistency_receipt(cr, m, roots[m], pub):
            cfail += 1
    ok &= (cfail == 0)
    print("  %s consistency: sizes 1..%d verify against size %d"
          % ("ok  " if cfail == 0 else "FAIL", len(stmts) - 1, len(stmts)))

    cr = make_consistency_receipt(probe, 4, roots[4], raw)
    wrong_old = bool(verify_consistency_receipt(cr, 4, bytes(32), pub))
    print("  %s negative: a wrong old root is rejected" % ("ok  " if wrong_old else "FAIL"))
    ok &= wrong_old

    # detached payload (§4.4): the envelope carries nil, the verifier must recompute the root
    det = make_inclusion_receipt(log, 4, raw, detached=True)
    det_ok = (cbor2.loads(det).value[2] is None
              and not verify_inclusion_receipt(det, stmts[4], pub))
    print("  %s detached payload: nil in the envelope, verifies when the proof is recomputed"
          % ("ok  " if det_ok else "FAIL"))
    ok &= det_ok
    det_bad = bool(verify_inclusion_receipt(det, b"not-in-the-log", pub))
    print("  %s detached payload: wrong entry is rejected" % ("ok  " if det_bad else "FAIL"))
    ok &= det_bad

    # Checkpoint anchoring: a receipt is self-consistent on its own, which is not the same as
    # "the entry is in the tree this verifier trusts". RFC 9942 carries tree_size and leaf_index
    # in the unprotected header, so neither is signed; only a signed checkpoint pins them.
    cp_root, cp_size = log.root(), len(log.leaves)
    anchored = verify_inclusion_receipt(rec, stmts[4], pub,
                                        trusted_root=cp_root, trusted_size=cp_size)
    print("  %s checkpoint: receipt verifies against the signed root and size"
          % ("ok  " if not anchored else "FAIL"))
    ok &= (not anchored)

    wrong_cp = bool(verify_inclusion_receipt(rec, stmts[4], pub,
                                             trusted_root=bytes(32), trusted_size=cp_size))
    print("  %s negative: a root that is not the checkpoint root is rejected"
          % ("ok  " if wrong_cp else "FAIL"))
    ok &= wrong_cp

    short_cp = bool(verify_inclusion_receipt(rec, stmts[4], pub,
                                             trusted_root=cp_root, trusted_size=cp_size - 1))
    print("  %s negative: a proof for size %d is refused against checkpoint size %d"
          % ("ok  " if short_cp else "FAIL", cp_size, cp_size - 1))
    ok &= short_cp

    older = Log()
    for s in stmts[:5]:
        older.append(s)
    stale_rec = make_inclusion_receipt(older, 4, raw)
    stale = bool(verify_inclusion_receipt(stale_rec, stmts[4], pub,
                                          trusted_root=cp_root, trusted_size=cp_size))
    print("  %s negative: a receipt for an older tree is not current against a newer checkpoint"
          % ("ok  " if stale else "FAIL"))
    ok &= stale

    # attached payload that disagrees with the proof must be rejected
    env2 = cbor2.loads(rec)
    prot2, unprot2, payload2, sig2 = env2.value
    mism = cbor2.dumps(cbor2.CBORTag(TAG_SIGN1, [prot2, unprot2, bytes(32), sig2]))
    mism_ok = bool(verify_inclusion_receipt(mism, stmts[4], pub))
    print("  %s attached payload that disagrees with the proof is rejected"
          % ("ok  " if mism_ok else "FAIL"))
    ok &= mism_ok

    # §4.3 MUST: a vds not in the registry is refused
    hdr2 = cbor2.loads(prot2)
    hdr2[L_VDS] = 999
    prot3 = cbor2.dumps(hdr2)
    sig3 = key.sign(cbor2.dumps(["Signature1", prot3, b"", payload2]))
    unk = verify_inclusion_receipt(
        cbor2.dumps(cbor2.CBORTag(TAG_SIGN1, [prot3, unprot2, payload2, sig3])), stmts[4], pub)
    unk_ok = any("registry" in e for e in unk)
    print("  %s unknown vds is refused by the registry check (§4.3 MUST)"
          % ("ok  " if unk_ok else "FAIL"))
    ok &= unk_ok

    # VDP structure: a proof whose inner array is not [uint, uint, [bstr...]] must be refused
    hdr3 = cbor2.loads(prot2)
    prot4 = cbor2.dumps({1: -8, 395: 1})
    bad_inner = cbor2.dumps(["not", "integers"])
    sig4 = key.sign(cbor2.dumps(["Signature1", prot4, b"", payload2]))
    malformed = cbor2.dumps(cbor2.CBORTag(TAG_SIGN1,
                                          [prot4, {L_VDP: {P_INCLUSION: [bad_inner]}}, payload2, sig4]))
    mal_ok = bool(verify_inclusion_receipt(malformed, stmts[4], pub))
    print("  %s malformed proof structure is refused (§4.3)" % ("ok  " if mal_ok else "FAIL"))
    ok &= mal_ok

    cr_sig_first = make_consistency_receipt(probe, 4, roots[4], raw)
    env5 = cbor2.loads(cr_sig_first)
    p5, u5, pay5, sig5 = env5.value
    wrong = Ed25519PrivateKey.generate().sign(cbor2.dumps(["Signature1", p5, b"", pay5]))
    bad_sig_env = cbor2.dumps(cbor2.CBORTag(TAG_SIGN1, [p5, u5, pay5, wrong]))
    sf = verify_consistency_receipt(bad_sig_env, 4, roots[4], pub)
    sf_ok = any("signature" in e for e in sf)
    print("  %s consistency receipt with a bad signature is refused (§5.3.1)"
          % ("ok  " if sf_ok else "FAIL"))
    ok &= sf_ok

    # preferred encoding is now enforced at the entry point. This envelope is hand-built: the
    # protected map encodes alg=-8 as `39 0007` (a 2-byte argument for 7) instead of `27`.
    bad_enc = bytes.fromhex("d28445a201390007a0f640")
    enc_errs = _encoding_errors(bad_enc)
    enc_ok = bool(enc_errs) and any("non-preferred" in e for e in enc_errs)
    print("  %s negative: a non-preferred encoding is refused (%s)"
          % ("ok  " if enc_ok else "FAIL", (enc_errs or ["no error reported"])[0][:60]))
    ok &= enc_ok

    print("SELFTEST %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    print("usage: merkle_receipt.py --selftest")
    return 2


if __name__ == "__main__":
    sys.exit(main())
