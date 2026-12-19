#!/usr/bin/env python3
"""Offline EduSecure certificate verification.

Usage:
    python scripts/verify_certificate.py CERT.json [--root keys/ca_root_cert.pem]

CERT.json is the certificate envelope as downloaded from
/courses/<id>/certificate/download ({"certificate", "certificate_id",
"signature", "signing_cert_pem", "issuer_cert_pem"}).

Checks (all offline, against the PINNED root file):
  1. certificate_id = SHA-256 over the exact canonical payload bytes
  2. chain: signing leaf -> Issuer -> pinned Root (dates, pathlen, KeyUsage)
  3. ECDSA-P256/SHA-256 signature over the canonical payload

Exit codes: 0 = VALID, 1 = INVALID, 2 = usage error (unreadable input).

Status: implemented (Phase 7); used in the demo for the tamper attack.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.certificates import verify_document  # noqa: E402
from crypto.certs import load_cert_pem  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline EduSecure certificate verification.")
    parser.add_argument("certificate", help="certificate envelope JSON file")
    parser.add_argument("--root", default="keys/ca_root_cert.pem",
                        help="pinned Root CA certificate file (default: keys/ca_root_cert.pem)")
    args = parser.parse_args()

    try:
        envelope = json.loads(Path(args.certificate).read_text(encoding="utf-8"))
    except OSError:
        print("ERROR: cannot read certificate input.")
        return 2
    except ValueError:
        print("INVALID: certificate verification failed.")
        return 1

    try:
        root_cert = load_cert_pem(args.root)
    except (OSError, ValueError):
        print("ERROR: cannot load pinned root.")
        return 2

    try:
        if not isinstance(envelope, dict) or not isinstance(envelope.get("certificate"), dict):
            raise ValueError("invalid envelope")
        for field in ("certificate_id", "signature", "signing_cert_pem", "issuer_cert_pem"):
            if not isinstance(envelope.get(field), str):
                raise ValueError("invalid envelope")
        verify_document(
            envelope["certificate"], envelope["certificate_id"], envelope["signature"],
            envelope["signing_cert_pem"].encode("ascii"),
            envelope["issuer_cert_pem"].encode("ascii"),
            root_cert,
        )
        # Prepare all display fields before printing VALID; malformed signed
        # payloads must not emit a success message and then crash.
        payload = envelope["certificate"]
        output = (
            "VALID: certificate verification passed.\n"
            f"  student: {payload['student_name']}\n"
            f"  course:  {payload['course_title']}\n"
            f"  grade:   {payload['grade']}\n"
            f"  serial:  {payload['serial']}\n"
            f"  id:      {envelope['certificate_id']}\n"
            f"  root:    {args.root} (pinned)"
        )
    except (ValueError, KeyError, TypeError):
        print("INVALID: certificate verification failed.")
        return 1

    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
