#!/usr/bin/env python3
"""Standalone verifier for AT-1 erasure certificates.

This is the artefact the independence claim rests on: it must run offline, need nothing from AT-1,
and keep working after we are gone. It has no dependency beyond `cryptography`.

It reads three formats:

  * /1.1  the current certificate. The signature covers EVERY field except itself, so an injected
          field breaks verification rather than riding along unsigned.
  * /1.0  the historical certificate, whose signature covered a fixed 7-field allowlist. Still
          verified byte-for-byte. A /1.1 certificate cannot be downgraded into this path because
          `cert_version` is itself signed.
  * /2.0  the dual-signed (Ed25519 + SLH-DSA) envelope. Previously this raised KeyError and exited
          1 — the same code as a rejected certificate — so a script could not tell "forged" from
          "I do not understand this file". Verifying the post-quantum member needs the AT-1
          engine; without it this reports UNSUPPORTED and exits 3 rather than implying a verdict.

Exit codes are deliberately distinct:
    0  verified
    1  rejected  (signature invalid, or a stated guarantee does not hold)
    2  usage error
    3  unsupported format / missing capability -- NOT a verdict

It reports what the certificate SAYS and whether the signature holds. It does not tell you the
erasure is legally sufficient: admissibility is a decision for a supervisor or a court, not a
property this or any tool can confer on a file.

Usage:  python at1_erasure_cert_verifier.py cert.json issuer_pubkey.hex
"""
from __future__ import annotations

import json
import sys

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
except ImportError:  # pragma: no cover
    print("this verifier needs the `cryptography` package: pip install cryptography", file=sys.stderr)
    raise SystemExit(3)

# The /1.0 signed set, frozen forever. Never add to this list: new fields belong to /1.1, which
# signs everything. Extending it here would silently change what old certificates mean.
LEGACY_BODY_KEYS = ("subject_id", "erased_at", "record_groups_erased", "archive_hash_before",
                    "archive_hash_after", "key_destruction_proof", "issuer")


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def canonical_body(cert: dict) -> bytes:
    """Reproduce the exact bytes the issuer signed, for whichever scheme this certificate uses."""
    if cert.get("cert_version"):
        # /1.1 -- everything except the signature. Mirrors ErasureCertificate._body().
        return _canon({k: v for k, v in cert.items() if k != "signature" and v is not None})
    keys = list(LEGACY_BODY_KEYS)
    if cert.get("payload_hash"):
        keys.append("payload_hash")
    return _canon({k: cert[k] for k in keys})


def verify(cert: dict, issuer_pubkey_hex: str) -> tuple[bool, list[str]]:
    """Return (signature_valid, list of guarantee failures)."""
    problems: list[str] = []
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(issuer_pubkey_hex))

    # A certificate naming a signing key must have been signed by that key, or `issuer` is
    # unbound text anyone can set.
    named = cert.get("issuer_key")
    if named and named != issuer_pubkey_hex:
        problems.append("issuer_key in the certificate does not match the public key supplied")

    try:
        pub.verify(bytes.fromhex(cert["signature"]), canonical_body(cert))
        sig_ok = True
    except (InvalidSignature, KeyError, ValueError):
        sig_ok = False

    # Which invariant applies depends on the mode, and getting this backwards would either wave
    # through a damaged archive or reject a correct redaction.
    if cert.get("erase_mode") == "redact":
        # The archive is MEANT to change — the subject's record was removed. What must hold is that
        # nobody else moved, which the survivor root carries.
        sb, sa = cert.get("survivor_root_before"), cert.get("survivor_root_after")
        if not sb or not sa:
            problems.append("redact certificate without survivor roots: nothing proves the "
                            "redaction spared the other subjects")
        elif sb != sa:
            problems.append("survivor_root_before != survivor_root_after: the redaction changed "
                            "another subject's data")
        if cert.get("archive_hash_before") == cert.get("archive_hash_after"):
            problems.append("redact certificate claims the archive is unchanged, but a redaction "
                            "removes a record and must change it")
    elif cert.get("archive_hash_before") != cert.get("archive_hash_after"):
        problems.append("archive_hash_before != archive_hash_after: the archive changed")
    return sig_ok, problems


MIGRATION_BODY_KEYS = ("type", "completed_at", "source_description", "subjects_expected",
                       "subjects_keyed", "subjects_skipped", "inventory_hash", "high_water_mark",
                       "issuer", "issuer_key")


def _verify_migration(att: dict, pub_hex: str) -> int:
    """Verify a migration-completion attestation and report what it does NOT establish."""
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
    body = _canon({k: att.get(k) for k in MIGRATION_BODY_KEYS})
    try:
        pub.verify(bytes.fromhex(att.get("signature", "")), body)
        sig_ok = True
    except (InvalidSignature, KeyError, ValueError):
        sig_ok = False

    named = att.get("issuer_key")
    key_ok = not named or named == pub_hex

    exp, kept = att.get("subjects_expected", 0), att.get("subjects_keyed", 0)
    skipped = att.get("subjects_skipped") or []
    complete = kept == exp and not skipped

    print("artefact          : MIGRATION COMPLETION ATTESTATION — this is NOT an erasure")
    print("                    certificate. It does not attest that any key was destroyed.")
    print(f"signature         : {'VALID' if sig_ok else 'INVALID'}")
    if not key_ok:
        print("  PROBLEM         : issuer_key does not match the public key supplied")
    print(f"issuer            : {att.get('issuer')}")
    print(f"source            : {att.get('source_description')}")
    print(f"coverage          : {kept}/{exp} subjects keyed"
          + (f"   {len(skipped)} SKIPPED" if skipped else ""))
    if skipped:
        shown = ", ".join(map(str, skipped[:8]))
        print(f"  skipped         : {shown}{' …' if len(skipped) > 8 else ''}")
    print(f"guarantee begins  : {att.get('high_water_mark')}")
    print(f"inventory hash    : {str(att.get('inventory_hash'))[:32]}…")

    print("\nWHAT THIS DOES NOT ESTABLISH")
    print("  · that the inventory it was checked against is itself complete — that list is the")
    print("    operator's assertion, and finding every location holding a person's data is the")
    print("    hard part of the problem, not this.")
    print("  · that any copy made BEFORE the stated high-water mark is covered. Snapshots, object")
    print("    versions, copy-on-write filesystems and time-travel tables keep the original bytes,")
    print("    and no retrofit reaches them.")

    if not sig_ok or not key_ok:
        print("\nREJECTED          : do not rely on this attestation.")
        return 1
    if not complete:
        print(f"\nINCOMPLETE        : the migration did not cover {len(skipped)} subject(s) on the")
        print("                    inventory. Erasure certificates issued for the subjects it DID")
        print("                    cover verify normally, so nothing else surfaces this gap.")
        return 1
    print("\nVERIFIED          : the signature holds and the migration covered every subject on")
    print("                    the inventory it was checked against.")
    return 0


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2:
        print("usage: python at1_erasure_cert_verifier.py cert.json issuer_pubkey.hex",
              file=sys.stderr)
        return 2

    try:
        cert = json.load(open(argv[0], encoding="utf-8"))
    except json.JSONDecodeError as e:
        print(f"not valid JSON: {e}", file=sys.stderr)
        return 3
    if not isinstance(cert, dict):
        print("not a certificate (expected a JSON object)", file=sys.stderr)
        return 3

    ctype = str(cert.get("type", ""))

    # A migration attestation is NOT an erasure certificate and must never be read as one. It says
    # a retrofit covered the subjects on someone's inventory; it says nothing about any key being
    # destroyed. Verifying it here is a convenience -- describing it as erasure would be a lie.
    if ctype.startswith("AT1_MIGRATION_ATTESTATION/"):
        return _verify_migration(cert, open(argv[1], encoding="utf-8").read().strip())

    # /2.0 dual-signed envelope -- say so plainly instead of failing like a rejection.
    if ctype.endswith("/2.0") or "sig" in cert and "alg" in cert:
        print(f"format            : {ctype or 'dual-signed envelope'}")
        print("UNSUPPORTED       : this is a /2.0 dual-signed envelope. Verifying its post-quantum")
        print("                    member requires the AT-1 engine (`at1 erase verify`). This tool")
        print("                    reads /1.0 and /1.1 certificates only.")
        print("\nNOT A VERDICT     : the certificate was not checked, neither accepted nor rejected.")
        return 3

    pub_hex = open(argv[1], encoding="utf-8").read().strip()
    sig_ok, problems = verify(cert, pub_hex)

    scheme = cert.get("cert_version") or "1.0 (legacy 7-field signature)"
    print(f"scheme            : {scheme}")
    print(f"signature         : {'VALID' if sig_ok else 'INVALID'}")
    hb, ha = cert.get("archive_hash_before", ""), cert.get("archive_hash_after", "")
    if cert.get("erase_mode") == "redact":
        sb, sa = cert.get("survivor_root_before", ""), cert.get("survivor_root_after", "")
        print("mode              : REDACT — the record itself was removed, not only its key, so")
        print("                    nothing about this person remains in the archive.")
        print(f"archive changed   : {hb != ha}  ({hb[:16]}… -> {ha[:16]}…)   expected under redact")
        print(f"others untouched  : {sb == sa}  (survivor root {sb[:16]}… "
              f"{'==' if sb == sa else '!='} {sa[:16]}…)")
    else:
        print(f"archive unchanged : {hb == ha}  ({hb[:16]}… {'==' if hb == ha else '!='} {ha[:16]}…)")
    if cert.get("prev_archive_hash"):
        print(f"chained to        : {cert['prev_archive_hash'][:16]}…   (previous certified state)")
    if cert.get("anchor_hash"):
        print(f"witnessed anchor  : {cert['anchor_hash'][:16]}…   by {cert.get('anchor_source')}")
    if cert.get("payload_hash"):
        print(f"payload_hash      : {cert['payload_hash']}   (external commitment, signed)")
    print(f"subject           : {cert.get('subject_id')}   issuer '{cert.get('issuer')}'")
    # A content hash is shared by every replica of an archive, so without an instance name a
    # certificate says nothing about WHICH deployment the erasure happened to.
    if cert.get("archive_instance"):
        print(f"archive instance  : {cert['archive_instance']}   (this certificate is evidence "
              f"about that archive only)")
    else:
        print("archive instance  : NOT NAMED — this certificate does not say which archive it is")
        print("                    about, and every replica and backup shares the hash above.")

    # Scheduled destruction is not destruction. Saying "erased" here would be false.
    scheduled = cert.get("effective_at")
    if scheduled:
        print(f"\nSTATUS            : SCHEDULED, NOT YET ERASED — requested {cert.get('erased_at')},")
        print(f"                    effective {scheduled}, cancellable until "
              f"{cert.get('revocable_until') or scheduled}.")
        print("                    The data is still readable until then.")
    else:
        print(f"erased at         : {cert.get('erased_at')}")

    for pr in problems:
        print(f"  PROBLEM         : {pr}")

    ok = sig_ok and not problems
    if ok:
        print("\nVERIFIED          : the signature holds and the stated guarantees are internally")
        print("                    consistent. Whether that satisfies a legal obligation is for a")
        print("                    supervisor or a court to decide, not for this tool.")
    else:
        print("\nREJECTED          : do not rely on this certificate.")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
