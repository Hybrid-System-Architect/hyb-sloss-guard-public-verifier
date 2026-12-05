# hyb-sloss-guard-public-verifier

Offline verifier for `hyb-sloss-guard-receipt/1` content-minimized signed operational receipts. One file, CPython 3.12 or newer, standard library only, no network access.

A receipt states, for one workspace, a keyed policy digest, the enforcement mode, the verified count and head of an append-only audit ledger, the covered period and the number of ledger rows per channel, decision and rule. It contains no file name, path, command or output. The issuer signs it with Ed25519 (RFC 8032).

## Commands

```sh
python3 -B verify_sloss_receipts.py --selftest
python3 -B verify_sloss_receipts.py verify vectors/receipt_newer.json --key-file vectors/issuer_public_key.txt
python3 -B verify_sloss_receipts.py compare vectors/receipt_older.json vectors/receipt_newer.json --key-file vectors/issuer_public_key.txt
python3 -B verify_sloss_receipts.py compare vectors/receipt_newer.json vectors/receipt_older.json --key-file vectors/issuer_public_key.txt   # exit 2: ledger_rollback
sha256sum -c SHA256SUMS
```

`--key HEX` takes the issuer key directly. Exit codes: 0 valid or consistent, 2 invalid or inconsistent, 1 selftest failure. Results are printed as JSON on stdout; rule names (`invalid_receipt`, `receipt_key_mismatch`, `invalid_receipt_key`, `ledger_rollback`, `ledger_fork`, `count_decreased:<rule>`, `counts_changed_without_rows`, `workspace_mismatch`, `issued_before_older`) go to stderr.

## What is checked

- **Signature.** Ed25519 over `hyb-sloss-guard-receipt/1\n` followed by the receipt body as compact JSON with sorted keys and ASCII escapes. Verification is strict: the identity key is refused, and the public key and the nonce point R must lie in the prime-order subgroup. Small-order and mixed-order keys therefore cannot make a forged receipt verify, which cofactored or unchecked verifiers allow.
- **Issuer.** The key in the receipt must equal the pinned key. Anyone can sign a receipt with a key of their own; only the pinned key identifies the issuer.
- **Shape.** Every field that `verify` and `compare` read must be present with the right type. Duplicate JSON keys, NaN and Infinity are refused.
- **Order.** `compare OLDER NEWER` requires the same workspace, a ledger count that did not fall, the same head for an equal count, and no per-rule count that decreased.

## Self-test

`--selftest` runs 13 checks: RFC 8032 section 7.1 tests 1 to 3 (key derivation, signature, verification, tampered input), all 8 small-order keys against all 8 small-order nonces, a mixed-order key A+T8 that satisfies the plain verification equation, a mixed-order nonce R+T2 that a cofactored verifier accepts, synthetic receipts for growth, rollback, fork, hidden denials and another workspace, manipulated count, key and signature, and the reference vectors in `vectors/` with altered fields, a foreign key, a missing signature and duplicate keys.

## Reference vectors

`vectors/receipt_older.json` and `vectors/receipt_newer.json` were issued by the HYB-SlossGuard runtime for one throwaway workspace; between them the ledger recorded allowed reads, denied credential reads and a denied shell command. `vectors/issuer_public_key.txt` holds the issuer's public key; the private key was deleted.

## Limits

The verifier authenticates signatures under a separately trusted issuer key and checks specified contradictions between receipt snapshots; it does not independently observe every host action, establish completeness of host runtime monitoring, or prove continuous enforcement. A receipt is an attestation by the holder of the signing key. It shows that this key signed these counts; it does not prove them to a third party who cannot inspect the workspace. `compare` detects a rollback only against a receipt you kept; a rolled-back ledger that later grew past every old count passes the count checks. The arithmetic is not constant-time, which does not matter for verification of public data.

Repository: https://github.com/Hybrid-System-Architect/hyb-sloss-guard-public-verifier

The corresponding closed HYB Systems engines are licensed separately through hybridarchitect@proton.me.
