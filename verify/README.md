# Verify an AT-1 erasure certificate

When AT-1 erases a data subject from an archive, it issues a signed **erasure certificate**. This folder
lets anyone check that certificate independently: offline, with standard open-source crypto, and with no
AT-1 software, no account, and no third party in the loop. If we disappeared tomorrow, every certificate we
ever issued would still verify with the file in this folder.

## What you need

- Python 3.8+
- One package: `pip install cryptography`

## Verify a certificate

```
python at1_erasure_cert_verifier.py cert.json issuer_pubkey.hex
```

- `cert.json` is the erasure certificate.
- `issuer_pubkey.hex` is the issuer's Ed25519 public key (64 hex characters), published separately.

The verifier recomputes the exact bytes the issuer signed and checks the Ed25519 signature against the public
key you supply. It also checks the internal guarantees: that the archive hash is unchanged for a key-destruction
erasure, or, for a `redact` erasure, that the survivor root proves no other subject's record moved.

## Try the worked example

```
python make_sample_cert.py                                  # writes sample_cert.json + issuer_pubkey.hex
python at1_erasure_cert_verifier.py sample_cert.json issuer_pubkey.hex
```

`make_sample_cert.py` mints a throwaway key and signs a sample certificate exactly as AT-1 does, so you can see
a full pass before you trust a real one. The key is discarded; it is a demonstration only.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Verified: the signature holds and the stated guarantees are internally consistent. |
| 1 | Rejected: the signature is invalid, or a stated guarantee does not hold. |
| 2 | Usage error. |
| 3 | Unsupported format or missing capability. This is **not** a verdict. |

Exit 3 covers a post-quantum `/2.0` dual-signed certificate, whose second signature needs the AT-1 engine to
check. This tool verifies the common `/1.0` and `/1.1` certificates.

## What it proves, and what it does not

It proves the certificate was signed by the holder of the named key and that its stated facts are internally
consistent. It does **not** decide whether an erasure satisfies a legal obligation: that is a judgment for a
supervisor or a court, not a property any tool can confer on a file. It also does not verify that the issuer's
inventory of where a person's data lived was itself complete; finding every copy is the hard part of the
problem and sits outside the certificate.

## License

This verifier is published so that AT-1 certificates can be checked without us. You may copy, run and
redistribute the files in this folder freely for the purpose of verifying AT-1 certificates.
