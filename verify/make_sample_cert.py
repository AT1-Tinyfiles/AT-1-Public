#!/usr/bin/env python3
"""Generate the worked example shipped with the verifier: a valid /1.1 erasure certificate
and its issuer public key, so anyone can run the verifier end-to-end before trusting a real one.

This mints a throwaway Ed25519 key, signs a sample certificate exactly as AT-1 does (the signed
body is every field except the signature, canonical JSON with sorted keys and no spaces), and
writes sample_cert.json + issuer_pubkey.hex. The key is discarded; this is a demonstration only.

    python make_sample_cert.py
"""
import hashlib
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def canonical_body(cert: dict) -> bytes:
    return json.dumps({k: v for k, v in cert.items() if k != "signature" and v is not None},
                      sort_keys=True, separators=(",", ":")).encode("utf-8")


def h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def main() -> None:
    sk = Ed25519PrivateKey.generate()
    pub_hex = sk.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

    # A crypto-erasure certificate: the subject's key was destroyed, so their records became
    # unreadable while the archive bytes themselves did not change (hash_before == hash_after).
    cert = {
        "cert_version": "1.1",
        "type": "AT1_ERASURE_CERT/1.1",
        "subject_id": "demo-subject-000123",
        "erased_at": "2026-11-30T12:00:00Z",
        "erase_mode": "crypto",
        "record_groups_erased": 3,
        "archive_hash_before": h("demo-archive-state"),
        "archive_hash_after": h("demo-archive-state"),   # unchanged: crypto-erasure moves no bytes
        "key_destruction_proof": h("demo-destroyed-subject-key"),
        "issuer": "The Silver Crown Group LLC (demonstration issuer)",
        "issuer_key": pub_hex,
        "archive_instance": "demo-prod-eu-1",
    }
    cert["signature"] = sk.sign(canonical_body(cert)).hex()

    with open("sample_cert.json", "w", encoding="utf-8") as f:
        json.dump(cert, f, indent=2)
        f.write("\n")
    with open("issuer_pubkey.hex", "w", encoding="utf-8") as f:
        f.write(pub_hex + "\n")
    print("wrote sample_cert.json and issuer_pubkey.hex")


if __name__ == "__main__":
    main()
