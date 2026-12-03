"""Create the Ed25519 key pair that signs rule bundles. Run once.

The private key is written to the path you give. It must stay outside the repository and offline.
The public key goes into security_check/security_check/keys/rules_pub.pem and is built into the app.
A new key pair needs a new app version: installed apps only trust the key they were built with.

    python tools/new_signing_key.py --private-key D:\\keys\\security_check_rules.pem
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
PUBLIC = ROOT / "security_check" / "security_check" / "keys" / "rules_pub.pem"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--private-key", type=Path, required=True, help="where to write the private key (outside the repository)")
    parser.add_argument("--replace", action="store_true", help="replace an existing public key in the repository")
    args = parser.parse_args(argv)

    private = args.private_key.resolve()
    if ROOT == private or ROOT in private.parents:
        print("The private key must not be stored inside the repository.", file=sys.stderr)
        return 2
    if private.exists():
        print(f"{private} exists already. Nothing was changed.", file=sys.stderr)
        return 2
    if PUBLIC.exists() and not args.replace:
        print(f"{PUBLIC} exists already. Use --replace to issue a new key (needs a new app version).", file=sys.stderr)
        return 2

    key = Ed25519PrivateKey.generate()
    private.parent.mkdir(parents=True, exist_ok=True)
    private.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    PUBLIC.parent.mkdir(parents=True, exist_ok=True)
    PUBLIC.write_bytes(
        key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    print(f"Private key: {private} (keep offline, make a backup)")
    print(f"Public key:  {PUBLIC} (commit this file)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
