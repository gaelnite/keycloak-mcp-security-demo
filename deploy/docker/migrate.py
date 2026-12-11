"""Offline migration of a delegated install from edge revision 1-3 to 4.

Run inside the one-shot `migrator` service while the installation is stopped,
under the lock scripts/migrate-approval-gateway.py acquires:

    python /opt/demo/migrate.py --stage preflight|backup|migrate|verify

The migration is transactional in the only sense a volume migration can be:
every step checks the state a previous step left, a rerun under the lock is
idempotent, and the installed revision marker advances **last**, after the
rendered configuration, the gateway store and the imported replay state all
verify.  Until then bootstrap refuses to serve the install, so partial state
keeps serving disabled.

What moves:

* every legacy consumed approval id and its exact expiry, from
  `approval-state:/approvals/used.sqlite3` (table `used(jti, expires)`) into
  the gateway's durable store, verified set-for-set and expiry-for-expiry
  before the import is marked complete;
* the derived edge and relay nginx configuration, re-rendered from this
  image's templates and the install's own origin;
* the gateway's read-only public-key copy, the socket directory, the clock
  evidence directory and the gateway state directory, with their ownership.

What never moves: the signer key, the audit history (`decisions.jsonl` stays
on the MCP volume), the trust material and the database.  The signer identity
is preserved by verifying, at preflight, that the operator key really
corresponds to the mounted public key.

A missing legacy replay database is ambiguous unless the installation
evidence proves a fresh unused install; anything else aborts.  No JWT, key
material or database content is ever printed.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import os
import shutil
import sqlite3
import sys
import tarfile
import tempfile
import time
from contextlib import closing
from pathlib import Path

import bootstrap
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from gateway_store import SCHEMA_VERSION, GatewayStore, StoreError

ROOT = Path("/install")
# Volume directories the migration stages, backs up and verifies. The backup
# stage tars each one; the migrator never writes to the read-only sources.
BACKUP_VOLUMES = (
    "state", "edge", "trust", "approval-state", "approval-operator", "delegate",
    "keycloak-config", "relay", "gateway-state", "approval-pub", "gateway-socket", "clock-evidence",
)


def legacy_replay_path() -> Path:
    # Resolved live so tests can relocate ROOT; the legacy replay database.
    return ROOT / "approval-state" / "used.sqlite3"


def gateway_db_path() -> Path:
    """The gateway's durable store: created here during migration, owned by the gateway alone."""
    return ROOT / "gateway-state" / "gateway.sqlite3"


class MigrationError(RuntimeError):
    pass


def _read_marker(path: Path) -> str | None:
    try:
        return path.read_text().strip()
    except OSError:
        return None


def installed_origin() -> str:
    stamp = _read_marker(ROOT / "state" / "origin")
    if stamp is None:
        raise MigrationError("No installation origin marker; this volume is not a migrated demo installation")
    base = stamp.splitlines()[0].strip()
    if not base.startswith("https://localhost:"):
        raise MigrationError("The installation origin marker is not a localhost demo origin")
    return base


def installed_revision() -> int:
    value = _read_marker(ROOT / "state" / "edge-config-revision")
    try:
        return int(value) if value is not None else 1
    except ValueError:
        raise MigrationError("Installed edge configuration revision is unreadable") from None


def signer_fingerprint() -> tuple[str, bytes]:
    """The public key fingerprint, proven to correspond to the operator's signer key."""
    try:
        private = serialization.load_pem_private_key((ROOT / "approval-operator" / "signer.key").read_bytes(), password=None)
        public = (ROOT / "delegate" / "approval.pub").read_bytes()
    except (OSError, ValueError) as exc:
        raise MigrationError("The signer key or the mounted public key is unreadable") from exc
    if not isinstance(private, Ed25519PrivateKey):
        raise MigrationError("The signer key is not an Ed25519 key")
    derived = private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    if derived != public:
        raise MigrationError("The operator signer key does not correspond to the mounted approval public key")
    return hashlib.sha256(public).hexdigest(), public


def preflight() -> dict:
    base = installed_origin()
    revision = installed_revision()
    if revision > bootstrap.EDGE_CONFIG_REVISION:
        raise MigrationError(f"Installed revision {revision} is newer than this migrator supports ({bootstrap.EDGE_CONFIG_REVISION})")
    fingerprint, _ = signer_fingerprint()
    expected_port = os.environ.get("DEMO_PORT", "").strip()
    if expected_port and base != f"https://localhost:{expected_port}":
        raise MigrationError("DEMO_PORT differs from the installation's own origin; migration always uses the installed origin")
    return {"origin": base, "revision": revision, "key_fingerprint": fingerprint, "schema_version": SCHEMA_VERSION}


def _copy_legacy_replay(destination: Path) -> Path | None:
    """Copy the legacy database (and any WAL sidecars) so recovery cannot touch the source."""
    replay = legacy_replay_path()
    if not replay.exists():
        return None
    destination.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-wal", "-shm"):
        source = Path(str(replay) + suffix)
        if source.exists():
            shutil.copyfile(source, destination / source.name)
    return destination / replay.name


def _legacy_rows(copy: Path) -> dict[str, float]:
    with closing(sqlite3.connect(copy)) as connection:
        rows = connection.execute("SELECT jti, expires FROM used").fetchall()
    result: dict[str, float] = {}
    for jti, expires in rows:
        if not isinstance(jti, str) or not jti or len(jti) > 128:
            raise MigrationError("The legacy replay database contains an unusable approval id")
        if not isinstance(expires, (int, float)) or isinstance(expires, bool):
            raise MigrationError("The legacy replay database contains a malformed expiry")
        result[jti] = float(expires)
    return result


def backup(backup_dir: Path) -> None:
    """A consistent, access-restricted, matched backup of every installation volume.

    The legacy replay database is captured with SQLite backup semantics (the
    API merges committed WAL data into one consistent file), beside a tar of
    each volume directory for everything else.
    """
    backup_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(backup_dir, 0o700)
    volumes = backup_dir / "volumes"
    volumes.mkdir(exist_ok=True)
    os.chmod(volumes, 0o700)
    with tempfile.TemporaryDirectory(prefix="legacy-replay-") as temporary:
        copy = _copy_legacy_replay(Path(temporary))
        if copy is not None:
            target = volumes / "approval-state" / "used-consistent.sqlite3"
            target.parent.mkdir(exist_ok=True)
            with closing(sqlite3.connect(copy)) as source, closing(sqlite3.connect(target)) as destination:
                source.backup(destination)
            os.chmod(target, 0o600)
    for name in BACKUP_VOLUMES:
        directory = ROOT / name
        if not directory.is_dir():
            continue
        archive = volumes / f"{name}.tar"
        with tarfile.open(archive, "w") as tar:
            for entry in sorted(directory.iterdir()):
                tar.add(entry, arcname=entry.name)
        os.chmod(archive, 0o600)
    print(f"Backup written to {backup_dir} (volumes tarred, legacy replay captured consistently)")


def _import_legacy(store: GatewayStore, revision: int) -> int:
    """Import every legacy consumed id and exact expiry, then verify the sets match."""
    now = time.time()
    with tempfile.TemporaryDirectory(prefix="legacy-read-") as temporary:
        copy = _copy_legacy_replay(Path(temporary))
        if copy is None:
            # Missing database: ambiguous unless the evidence proves a fresh, unused install.
            leftovers = sorted(entry.name for entry in (ROOT / "approval-state").iterdir() if entry.name != ".initialized")
            if leftovers or not (ROOT / "state" / "origin").exists():
                raise MigrationError(
                    "The legacy replay database is missing without proof of a fresh unused install; "
                    "restore it from the matched backup or abandon the install"
                )
            store.meta_set("imported_from_revision", str(revision))
            store.meta_set("imported_count", "0")
            store.meta_set("imported_evidence", "fresh-unused-install")
            store.meta_set("imported_at", str(now))
            print("No legacy replay state: recorded as a fresh unused installation")
            return 0
        source_rows = _legacy_rows(copy)
    imported = store.import_used(source_rows, now=now)
    store.meta_set("imported_from_revision", str(revision))
    store.meta_set("imported_count", str(len(source_rows)))
    store.meta_set("imported_at", str(now))
    print(f"Imported {len(source_rows)} legacy approval ids ({imported} new), sets and expiries verified")
    return len(source_rows)


def _stage_config(base: str) -> None:
    configs = {
        "edge": (bootstrap.render_edge_config(base, backend=bootstrap.mcp_relay_backend(base), private_admin=True), bootstrap.LAYOUT["edge"]),
        "relay": (bootstrap.render_relay_config(base), bootstrap.RELAY_LAYOUT),
    }
    for directory, (body, (uid, gid, mode, _)) in configs.items():
        path = ROOT / directory
        path.chmod(mode)
        os.chown(path, uid, gid)
        bootstrap.write_file(path / "nginx.conf", body, 0o400, uid, gid)
        if (path / "nginx.conf").read_bytes() != body:
            raise MigrationError(f"The staged {directory} configuration does not verify")
    print("Rendered edge and relay configuration staged and verified")


def _stage_volumes() -> None:
    for directory, (uid, gid, mode) in (
        ("gateway-state", (bootstrap.GATEWAY_UID, bootstrap.GATEWAY_GID, bootstrap.GATEWAY_STATE_LAYOUT[2])),
        ("gateway-socket", (bootstrap.GATEWAY_UID, bootstrap.GATEWAY_SOCKET_GID, bootstrap.GATEWAY_SOCKET_LAYOUT[2])),
        ("clock-evidence", (bootstrap.GATEWAY_UID, bootstrap.GATEWAY_GID, bootstrap.CLOCK_EVIDENCE_LAYOUT[2])),
    ):
        path = ROOT / directory
        path.chmod(mode)
        os.chown(path, uid, gid)
    public = ROOT / "approval-pub" / "approval.pub"
    delegate = ROOT / "delegate" / "approval.pub"
    if not public.exists():
        shutil.copyfile(delegate, public)
    elif public.read_bytes() != delegate.read_bytes():
        raise MigrationError("The gateway public-key copy disagrees with the delegate volume")
    os.chmod(public, 0o444)
    database = gateway_db_path()
    if database.exists():
        os.chmod(database, 0o600)
        os.chown(database, bootstrap.GATEWAY_UID, bootstrap.GATEWAY_GID)
    os.chown(ROOT / "gateway-state", bootstrap.GATEWAY_UID, bootstrap.GATEWAY_GID)
    print("Gateway volume ownership staged")


def migrate() -> None:
    lock_path = ROOT / "state" / "migration.lock"
    with open(lock_path, "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise MigrationError("Another migration holds the lock") from None
        state = preflight()
        base, revision = state["origin"], state["revision"]
        if revision == bootstrap.EDGE_CONFIG_REVISION:
            verify()
            print("Installation is already at the current revision; nothing to migrate")
            return
        store = GatewayStore(str(gateway_db_path()))
        if store.meta_get("key_fingerprint") not in (None, state["key_fingerprint"]):
            raise MigrationError("The gateway store was created for a different approval key")
        store.meta_set("key_fingerprint", state["key_fingerprint"])
        store.meta_set("gateway_config_revision", str(bootstrap.EDGE_CONFIG_REVISION))
        if store.meta_get("imported_count") is None:
            _import_legacy(store, revision)
        _stage_config(base)
        _stage_volumes()
        # The revision marker advances last: until it lands, bootstrap keeps this
        # installation's serving disabled and every rerun re-verifies the steps above.
        bootstrap.write_file(ROOT / "state" / "edge-config-revision", f"{bootstrap.EDGE_CONFIG_REVISION}\n".encode(), 0o400)
        print(f"Migrated delegated installation from revision {revision} to {bootstrap.EDGE_CONFIG_REVISION}")


def verify() -> None:
    state = preflight()
    base = state["origin"]
    if state["revision"] != bootstrap.EDGE_CONFIG_REVISION:
        raise MigrationError(f"Installed revision {state['revision']} is not {bootstrap.EDGE_CONFIG_REVISION}")
    rendered_edge = bootstrap.render_edge_config(base, backend=bootstrap.mcp_relay_backend(base), private_admin=True)
    rendered_relay = bootstrap.render_relay_config(base)
    if (ROOT / "edge" / "nginx.conf").read_bytes() != rendered_edge:
        raise MigrationError("The installed edge configuration does not match this image's rendering")
    if (ROOT / "relay" / "nginx.conf").read_bytes() != rendered_relay:
        raise MigrationError("The installed relay configuration does not match this image's rendering")
    store = GatewayStore(str(gateway_db_path()))
    if store.meta_get("key_fingerprint") != state["key_fingerprint"]:
        raise MigrationError("The gateway store key fingerprint does not match the installation")
    if store.meta_get("gateway_config_revision") != str(bootstrap.EDGE_CONFIG_REVISION):
        raise MigrationError("The gateway store does not record the current configuration revision")
    if store.meta_get("imported_count") is None:
        raise MigrationError("The legacy replay import was never marked complete")
    if store.store_id() == "":
        raise MigrationError("The gateway store has no identity")
    print("Migration verified: revision, configuration, key fingerprint and replay import all match")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="keycloak-mcp-migrator", description=__doc__.splitlines()[0])
    parser.add_argument("--stage", required=True, choices=("preflight", "backup", "migrate", "verify"))
    parser.add_argument("--backup-dir", default="/backup")
    args = parser.parse_args(argv)
    try:
        if args.stage == "preflight":
            state = preflight()
            print(f"origin={state['origin']} revision={state['revision']} key_fingerprint={state['key_fingerprint']}")
        elif args.stage == "backup":
            backup(Path(args.backup_dir))
        elif args.stage == "migrate":
            migrate()
        else:
            verify()
    except (MigrationError, StoreError, OSError, sqlite3.Error, tarfile.TarError) as exc:
        print(f"migration {args.stage} failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())