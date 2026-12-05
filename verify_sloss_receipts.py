# HYB-SlossGuard public receipt verifier
# Copyright (c) 2026 Hybrid-System-Architect | hybridarchitect@proton.me
# SPDX-License-Identifier: ISC
"""Verify signed hyb-sloss-guard-receipt/1 receipts offline. Python 3.12+, standard library only.

  verify_sloss_receipts.py verify RECEIPT --key-file vectors/issuer_public_key.txt
  verify_sloss_receipts.py compare OLDER NEWER --key HEX
  verify_sloss_receipts.py --selftest

A receipt is a JSON document {"receipt": body, "public_key": hex, "signature": hex}.
The signature is Ed25519 (RFC 8032) over b"hyb-sloss-guard-receipt/1\\n" followed by
the body as compact JSON with sorted keys and ASCII escapes. Verification is strict:
besides the RFC 8032 equation, the public key must not be the identity and both the
key and the nonce point R must lie in the prime-order subgroup, so small-order and
mixed-order keys cannot make a forged receipt verify.

Exit codes: 0 valid / consistent, 2 invalid or inconsistent, 1 selftest failure.
"""

import argparse
import hashlib
import hmac
import json
from pathlib import Path
import sys

FORMAT = "hyb-sloss-guard-receipt/1"
DOMAIN = FORMAT.encode("ascii") + b"\n"
NAME = "verify_sloss_receipts"
READ_LIMIT = 1024 * 1024


class Invalid(Exception):
    """A receipt, key or comparison input that must be refused; str() is the rule name."""


# --- Ed25519 over edwards25519, extended coordinates (RFC 8032, section 5.1) ---

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)
IDENTITY = (0, 1, 1, 0)


def point_add(a, b):
    first = (a[1] - a[0]) * (b[1] - b[0]) % P
    second = (a[1] + a[0]) * (b[1] + b[0]) % P
    third = 2 * a[3] * b[3] * D % P
    fourth = 2 * a[2] * b[2] % P
    e, f, g, h = second - first, fourth - third, fourth + third, second + first
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def point_multiply(scalar, point):
    result = IDENTITY
    while scalar > 0:
        if scalar & 1:
            result = point_add(result, point)
        point = point_add(point, point)
        scalar >>= 1
    return result


def point_equal(a, b):
    return (a[0] * b[2] - b[0] * a[2]) % P == 0 and (a[1] * b[2] - b[1] * a[2]) % P == 0


def recover_x(y, sign):
    if y >= P:
        return None
    square = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if square == 0:
        return None if sign else 0
    x = pow(square, (P + 3) // 8, P)
    if (x * x - square) % P:
        x = x * SQRT_M1 % P
    if (x * x - square) % P:
        return None
    return P - x if (x & 1) != sign else x


BASE_Y = 4 * pow(5, P - 2, P) % P
BASE_X = recover_x(BASE_Y, 0)
BASE = (BASE_X, BASE_Y, 1, BASE_X * BASE_Y % P)


def compress(point):
    inverse = pow(point[2], P - 2, P)
    x, y = point[0] * inverse % P, point[1] * inverse % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def decompress(raw):
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % P)


def hash_scalar(data):
    return int.from_bytes(hashlib.sha512(data).digest(), "little") % L


def prime_order(point):
    """True when the point lies in the subgroup of order L (the identity included)."""
    return point_equal(point_multiply(L, point), IDENTITY)


def verify_signature(public, message, signature):
    """Strict RFC 8032 verification with identity, small-order and mixed-order rejection."""
    if len(public) != 32 or len(signature) != 64:
        return False
    a, r = decompress(public), decompress(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if a is None or r is None or s >= L:
        return False
    if point_equal(a, IDENTITY) or not prime_order(a) or not prime_order(r):
        return False
    h = hash_scalar(signature[:32] + public + message)
    return point_equal(point_multiply(s, BASE), point_add(r, point_multiply(h, a)))


# --- Receipts ---

def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise Invalid("invalid_receipt")
        value[key] = item
    return value


def _constant(_):
    raise Invalid("invalid_receipt")


def parse_document(raw):
    """Parse receipt JSON: UTF-8, no duplicate keys, no NaN or Infinity."""
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_constant)
    except (ValueError, RecursionError) as error:
        raise Invalid("invalid_receipt") from error
    if not isinstance(value, dict):
        raise Invalid("invalid_receipt")
    return value


def canonical(body):
    return DOMAIN + json.dumps(body, sort_keys=True, ensure_ascii=True, allow_nan=False,
                               separators=(",", ":")).encode("ascii")


def _hex(value, size, rule="invalid_receipt"):
    if not isinstance(value, str) or len(value) != 2 * size:
        raise Invalid(rule)
    try:
        return bytes.fromhex(value)
    except ValueError as error:
        raise Invalid(rule) from error


def _digest(value):
    return isinstance(value, str) and len(value) == 64 and set(value) <= set("0123456789abcdef")


def _count(value):
    return type(value) is int and value >= 0


def _moment(value, optional=False):
    return (optional and value is None) or (isinstance(value, str) and len(value) == 20)


def shaped(body):
    """True when a signed body has every field that verify and compare read."""
    try:
        policy, ledger, decisions = body["policy"], body["ledger"], body["decisions"]
        return (isinstance(body.get("software"), str) and _moment(body.get("issued"))
                and _digest(body.get("workspace")) and isinstance(policy, dict)
                and _digest(policy.get("digest")) and policy.get("mode") in ("enforce", "observe")
                and _count(policy.get("version")) and isinstance(policy.get("entries"), dict)
                and all(isinstance(k, str) and _count(v) for k, v in policy["entries"].items())
                and isinstance(ledger, dict) and _count(ledger.get("count")) and _digest(ledger.get("head"))
                and _count(ledger.get("archived_segments")) and _count(ledger.get("fragment_fingerprints"))
                and _moment(ledger.get("first"), True) and _moment(ledger.get("last"), True)
                and isinstance(decisions, dict)
                and all(isinstance(k, str) and k.count("/") == 2 and _count(v) for k, v in decisions.items())
                and sum(decisions.values()) == ledger.get("count"))
    except (KeyError, TypeError, AttributeError):
        return False


def pinned_key(text):
    return _hex(text.strip().lower() if isinstance(text, str) else text, 32, "invalid_receipt_key")


def check(document, pinned):
    """Return the verified body of a parsed receipt document or raise Invalid."""
    if set(document) != {"receipt", "public_key", "signature"} or not isinstance(document["receipt"], dict):
        raise Invalid("invalid_receipt")
    body = document["receipt"]
    public = _hex(document["public_key"], 32)
    if not hmac.compare_digest(public, pinned):
        raise Invalid("receipt_key_mismatch")
    signature = _hex(document["signature"], 64)
    if body.get("format") != FORMAT or not verify_signature(public, canonical(body), signature):
        raise Invalid("invalid_receipt")
    if not shaped(body):
        raise Invalid("invalid_receipt")
    return body


def compare(older, newer):
    """Check that newer can follow older on the same ledger; return (problems, summary)."""
    problems = []
    if older["workspace"] != newer["workspace"]:
        problems.append("workspace_mismatch")
    if newer["issued"] < older["issued"]:
        problems.append("issued_before_older")
    old_count, new_count = older["ledger"]["count"], newer["ledger"]["count"]
    if new_count < old_count:
        problems.append("ledger_rollback")
    elif new_count == old_count and newer["ledger"]["head"] != older["ledger"]["head"]:
        problems.append("ledger_fork")
    names = sorted(set(older["decisions"]) | set(newer["decisions"]))
    delta = {name: newer["decisions"].get(name, 0) - older["decisions"].get(name, 0) for name in names}
    problems += [f"count_decreased:{name}" for name, change in delta.items() if change < 0]
    if new_count == old_count and any(delta.values()):
        problems.append("counts_changed_without_rows")
    if sum(delta.values()) != new_count - old_count:
        problems.append("decision_rows_mismatch")
    summary = {"consistent": not problems, "problems": problems, "new_rows": new_count - old_count,
               "delta": {name: change for name, change in delta.items() if change},
               "policy_changed": older["policy"]["digest"] != newer["policy"]["digest"],
               "mode": [older["policy"]["mode"], newer["policy"]["mode"]],
               "period": [older["issued"], newer["issued"]]}
    return problems, summary


def read_file(path):
    with open(path, "rb") as stream:
        raw = stream.read(READ_LIMIT + 1)
    if len(raw) > READ_LIMIT:
        raise Invalid("invalid_receipt")
    return raw


def load(path, pinned):
    return check(parse_document(read_file(path)), pinned)


def emit(value):
    print(json.dumps(value, sort_keys=True, separators=(",", ":")))


# --- Selftest ---

# RFC 8032, section 7.1, tests 1 to 3: (secret key, public key, message, signature).
RFC_VECTORS = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]


def _expand(secret):
    digest = hashlib.sha512(secret).digest()
    scalar = int.from_bytes(digest[:32], "little")
    return (scalar & ((1 << 254) - 8)) | (1 << 254), digest[32:]


def _public(secret):
    return compress(point_multiply(_expand(secret)[0], BASE))


def _sign(secret, message, public=None, nonce_offset=None):
    """RFC 8032 signing for the selftest; public and nonce_offset build malformed variants."""
    scalar, prefix = _expand(secret)
    public = public or _public(secret)
    nonce = hash_scalar(prefix + message)
    point = point_multiply(nonce, BASE)
    if nonce_offset is not None:
        point = point_add(point, nonce_offset)
    encoded = compress(point)
    s = (nonce + hash_scalar(encoded + public + message) * scalar) % L
    return encoded + s.to_bytes(32, "little")


def _cofactored(public, message, signature):
    """8sB = 8R + 8hA without subgroup checks: what lenient verifiers accept."""
    a, r = decompress(public), decompress(signature[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    h = hash_scalar(signature[:32] + public + message)
    left = point_multiply(8 * s, BASE)
    return point_equal(left, point_multiply(8, point_add(r, point_multiply(h, a))))


def _torsion():
    """The eight points of the small-order subgroup, generated from one point of order 8."""
    y = 2
    while True:
        candidate = decompress(y.to_bytes(32, "little"))
        if candidate is not None:
            torsion = point_multiply(L, candidate)
            if not point_equal(point_multiply(4, torsion), IDENTITY):
                break
        y += 1
    points, current = [], IDENTITY
    for _ in range(8):
        points.append(current)
        current = point_add(current, torsion)
    return points


def _synthetic(secret, count, head, decisions, issued, workspace="a" * 64):
    body = {"format": FORMAT, "issued": issued, "software": "HYB-SlossGuard selftest",
            "workspace": workspace,
            "policy": {"digest": "b" * 64, "mode": "enforce", "version": 1,
                       "entries": {"commands": 0, "host_tools": 0, "mcp_tools": 0, "protected": 0}},
            "ledger": {"count": count, "head": head, "archived_segments": 0, "verified": "all segments",
                       "first": "2026-12-01T10:00:00Z", "last": issued, "fragment_fingerprints": 0},
            "decisions": decisions}
    return {"receipt": body, "public_key": _public(secret).hex(), "signature": _sign(secret, canonical(body)).hex()}


def _refused(document, pinned, rule):
    try:
        check(json.loads(json.dumps(document)), pinned)
    except Invalid as exc:
        return str(exc) == rule
    return False


def selftest(vectors):
    checks = []

    def record(name, passed):
        checks.append((name, bool(passed)))
        print(f"[{'PASS' if passed else 'FAIL'}] {name}", flush=True)

    for number, (secret, public, message, signature) in enumerate(RFC_VECTORS, 1):
        secret, public, message, signature = map(bytes.fromhex, (secret, public, message, signature))
        tampered = bytearray(signature)
        tampered[5] ^= 1
        record(f"RFC 8032 test {number}: key, signature, verification, tampered refused",
               _public(secret) == public and _sign(secret, message) == signature
               and verify_signature(public, message, signature)
               and not verify_signature(public, message + b"x", signature)
               and not verify_signature(public, message, bytes(tampered)))

    torsion = _torsion()
    message = b"never signed"
    lenient = refused = 0
    for small in torsion:
        key = compress(small)
        for nonce in torsion:
            forged = compress(nonce) + bytes(32)
            lenient += _cofactored(key, message, forged)
            refused += not verify_signature(key, message, forged)
    record("Small-order keys: all 8 torsion keys x 8 forged nonces refused "
           f"(a cofactored verifier accepts {lenient} of 64)", refused == 64 and lenient > 0)

    secret = bytes.fromhex(RFC_VECTORS[1][0])
    honest = _public(secret)
    mixed = compress(point_add(decompress(honest), torsion[1]))
    for counter in range(4096):
        message = b"mixed %d" % counter
        signature = _sign(secret, message, public=mixed)
        if hash_scalar(signature[:32] + mixed + message) % 8 == 0:
            break
    record("Mixed-order key A+T8: valid under the plain equation, refused here",
           point_equal(point_multiply(int.from_bytes(signature[32:], "little"), BASE),
                       point_add(decompress(signature[:32]),
                                 point_multiply(hash_scalar(signature[:32] + mixed + message), decompress(mixed))))
           and not verify_signature(mixed, message, signature))
    shifted = _sign(secret, b"nonce", nonce_offset=torsion[4])
    record("Mixed-order nonce R+T2: a cofactored verifier accepts, refused here",
           _cofactored(honest, b"nonce", shifted) and not verify_signature(honest, b"nonce", shifted))

    pinned = honest
    old = _synthetic(secret, 10, "1" * 64, {"hook/allow/allow": 7, "hook/deny/credential_read": 3},
                     "2026-12-02T10:00:00Z")
    new = _synthetic(secret, 14, "2" * 64, {"hook/allow/allow": 10, "hook/deny/credential_read": 4},
                     "2026-12-03T10:00:00Z")
    ok_old, ok_new = check(old, pinned), check(new, pinned)
    record("Synthetic receipts: growth is consistent", compare(ok_old, ok_new)[0] == [])
    mismatched = _synthetic(secret, 15, "2" * 64, ok_new["decisions"], "2026-12-03T10:00:00Z")
    record("Valid signature with decision-row mismatch is refused; direct comparison detects mismatch",
           verify_signature(pinned, canonical(mismatched["receipt"]), bytes.fromhex(mismatched["signature"]))
           and _refused(mismatched, pinned, "invalid_receipt")
           and compare(ok_old, mismatched["receipt"])[0] == ["decision_rows_mismatch"])
    record("Rollback: newer compared as older gives ledger_rollback and count decreases",
           compare(ok_new, ok_old)[0] == ["issued_before_older", "ledger_rollback",
                                          "count_decreased:hook/allow/allow",
                                          "count_decreased:hook/deny/credential_read"])
    fork = check(_synthetic(secret, 10, "3" * 64, {"hook/allow/allow": 7, "hook/deny/credential_read": 3},
                            "2026-12-03T10:00:00Z"), pinned)
    hidden = check(_synthetic(secret, 14, "2" * 64, {"hook/allow/allow": 14}, "2026-12-03T11:00:00Z"), pinned)
    elsewhere = check(_synthetic(secret, 14, "2" * 64, ok_new["decisions"], "2026-12-03T10:00:00Z",
                                 workspace="c" * 64), pinned)
    expected_hidden = ["count_decreased:hook/deny/credential_read", "counts_changed_without_rows"]
    record("Fork, hidden denials and another workspace are reported",
           compare(ok_old, fork)[0] == ["ledger_fork"] and compare(ok_new, hidden)[0] == expected_hidden
           and compare(ok_new, elsewhere)[0] == ["workspace_mismatch"])
    raised = json.loads(json.dumps(new))
    raised["receipt"]["ledger"]["count"] += 1
    other = json.loads(json.dumps(new))
    other["public_key"] = _public(bytes.fromhex(RFC_VECTORS[2][0])).hex()
    flipped = json.loads(json.dumps(new))
    flipped["signature"] = ("0" if new["signature"][0] != "0" else "1") + new["signature"][1:]
    record("Manipulated synthetic receipts refused (count, key, signature)",
           _refused(raised, pinned, "invalid_receipt") and _refused(other, pinned, "receipt_key_mismatch")
           and _refused(flipped, pinned, "invalid_receipt"))

    try:
        issuer = pinned_key(read_file(vectors / "issuer_public_key.txt").decode("ascii"))
        older, newer = (load(vectors / name, issuer) for name in ("receipt_older.json", "receipt_newer.json"))
        problems, summary = compare(older, newer)
        backwards, _ = compare(newer, older)
        record("Reference vectors: both receipts verify against the pinned issuer key, newer extends older",
               problems == [] and summary["new_rows"] > 0)
        record("Reference vectors: swapped order is reported as ledger_rollback",
               "ledger_rollback" in backwards and any(item.startswith("count_decreased:") for item in backwards))
        document = parse_document(read_file(vectors / "receipt_newer.json"))
        cases = []
        for path, change in ((("ledger", "count"), 1), (("decisions",), {"hook/allow/allow": 0}),
                             (("policy", "mode"), "observe")):
            altered = json.loads(json.dumps(document))
            target = altered["receipt"]
            for key in path[:-1]:
                target = target[key]
            if isinstance(change, int):
                target[path[-1]] += change
            else:
                target[path[-1]] = change
            cases.append(_refused(altered, issuer, "invalid_receipt"))
        cases.append(_refused(document, honest, "receipt_key_mismatch"))
        missing = json.loads(json.dumps(document))
        del missing["signature"]
        cases.append(_refused(missing, issuer, "invalid_receipt"))
        duplicate = read_file(vectors / "receipt_newer.json").replace(b"{", b'{"signature":"00",', 1)
        try:
            parse_document(duplicate)
            cases.append(False)
        except Invalid:
            cases.append(True)
        record("Reference vectors: altered count, decisions or mode, foreign key, missing signature "
               "and duplicate keys refused", all(cases))
    except (OSError, Invalid, KeyError, TypeError, ValueError) as exc:
        record(f"Reference vectors readable and valid ({type(exc).__name__}: {exc})", False)

    passed = sum(ok for _name, ok in checks)
    print(f"{passed} of {len(checks)} checks passed.")
    return 0 if passed == len(checks) else 1


def main(argv=None):
    parser = argparse.ArgumentParser(prog=NAME, description="Verify hyb-sloss-guard-receipt/1 receipts offline.")
    parser.add_argument("--selftest", action="store_true", help="run the built-in checks and exit")
    commands = parser.add_subparsers(dest="action")
    for name, help_text in (("verify", "verify one receipt against the pinned issuer key"),
                            ("compare", "verify two receipts and check that NEWER extends OLDER")):
        command = commands.add_parser(name, help=help_text)
        if name == "verify":
            command.add_argument("receipt", type=Path)
        else:
            command.add_argument("older", type=Path)
            command.add_argument("newer", type=Path)
        key = command.add_mutually_exclusive_group(required=True)
        key.add_argument("--key", help="issuer public key, 64 hex characters")
        key.add_argument("--key-file", type=Path, help="file that holds the issuer public key in hex")
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest(Path(__file__).resolve().parent / "vectors")
    if args.action is None:
        parser.print_usage(sys.stderr)
        return 2
    try:
        pinned = pinned_key(args.key if args.key else read_file(args.key_file).decode("ascii", "replace"))
        if args.action == "verify":
            body = load(args.receipt, pinned)
            emit({"valid": True, "pinned": True, "software": body["software"], "issued": body["issued"],
                  "mode": body["policy"]["mode"], "count": body["ledger"]["count"],
                  "decisions": body["decisions"]})
            return 0
        problems, summary = compare(load(args.older, pinned), load(args.newer, pinned))
    except (Invalid, OSError) as exc:
        print(f"{NAME}: {exc}", file=sys.stderr)
        return 2
    emit(summary)
    for problem in problems:
        print(f"{NAME}: {problem}", file=sys.stderr)
    return 2 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
