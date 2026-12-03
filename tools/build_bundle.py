"""Build and sign the rule bundle of a release, or check an existing one.

    python tools/build_bundle.py --private-key D:\\keys\\security_check_rules.pem
    python tools/build_bundle.py --verify release/rules-bundle.tar.gz --same-as-repo

The bundle version is the "version" in security_check/security_check/rules_data/rules.json (JJJJ.MM.N). Raise it before building.
The private key never goes to GitHub: the archive is signed here, committed, and the release workflow only checks and publishes it.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import sys
import tarfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "security_check"
sys.path.insert(0, str(APP))

from security_check import bundle  # noqa: E402
from security_check.const import VERSION  # noqa: E402

SOURCE = APP / "security_check" / "rules_data"


def build(private_key_pem: bytes, *, min_app: str = VERSION, created: datetime | None = None) -> bytes:
    """Signed archive of the tables in the repository."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    key = load_pem_private_key(private_key_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("The private key is not an Ed25519 key.")
    files = {name: (SOURCE / name).read_bytes() for name in bundle.FILES}
    docs = {name: json.loads(data) for name, data in files.items()}
    bundle.validate(docs)
    manifest = {
        "version": docs["rules.json"]["version"],
        "created": (created or datetime.now(UTC)).isoformat(timespec="seconds"),
        "min_addon_version": min_app,
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
    }
    files[bundle.MANIFEST] = json.dumps(manifest, indent=2).encode("utf-8")
    files[bundle.SIGNATURE] = base64.b64encode(key.sign(files[bundle.MANIFEST]))
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = int((created or datetime.now(UTC)).timestamp())
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def check(archive: bytes, *, same_as_repo: bool = False, expect_version: str | None = None) -> dict:
    """Verify an archive against the public key in the repository, as the app would (version order aside)."""
    files = bundle.read_archive(archive)
    docs = bundle.verify(files, key_pem=bundle.public_key(), current="2000.1.0", reference=None)
    manifest = docs[bundle.MANIFEST]
    if same_as_repo:  # the release must carry exactly the reviewed files
        differing = [name for name in bundle.FILES if files[name] != (SOURCE / name).read_bytes()]
        if differing:
            raise bundle.BundleError("bad_content", "differs from the repository: " + ", ".join(differing))
    if expect_version and manifest["version"] != expect_version:
        raise bundle.BundleError("bad_version", f"archive holds {manifest['version']}, expected {expect_version}")
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--private-key", type=Path, help="Ed25519 private key (PEM), kept outside the repository")
    parser.add_argument("--out", type=Path, default=ROOT / "release" / "rules-bundle.tar.gz")
    parser.add_argument("--min-app", default=VERSION, help="oldest app version that may use this bundle")
    parser.add_argument("--verify", type=Path, help="only check this archive against the public key")
    parser.add_argument("--same-as-repo", action="store_true", help="with --verify: the archive must hold the files of this checkout")
    parser.add_argument("--expect-version", help="with --verify: the archive must have this bundle version")
    args = parser.parse_args(argv)

    if args.verify:
        try:
            manifest = check(args.verify.read_bytes(), same_as_repo=args.same_as_repo, expect_version=args.expect_version)
        except (bundle.BundleError, OSError) as err:
            print(f"Refused: {err}", file=sys.stderr)
            return 1
        print(f"OK: rules {manifest['version']} from {manifest['created']}, needs app {manifest['min_addon_version']} or newer")
        return 0
    if not args.private_key:
        parser.error("--private-key or --verify is required")
    archive = build(args.private_key.read_bytes(), min_app=args.min_app)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(archive)
    print(f"Written: {args.out} ({len(archive)} bytes)")
    if bundle.public_key():
        try:
            check(archive)
        except bundle.BundleError as err:
            print(f"The archive does not verify against the public key in the repository: {err}", file=sys.stderr)
            return 1
        print("Verified against security_check/keys/rules_pub.pem")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
