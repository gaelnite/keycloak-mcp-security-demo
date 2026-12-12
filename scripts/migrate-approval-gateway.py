#!/usr/bin/env python3
"""Operator entry point: migrate a stopped delegated install to edge revision 4.

    python scripts/migrate-approval-gateway.py --project kc-approval-123 --port 49448

The script refuses to run against a live write path.  It verifies the
installation is stopped (the components that can serve the old write route are
not running and cannot auto-restart), takes a matched, access-restricted backup
— every installation volume, the legacy replay database captured with SQLite
backup semantics including committed WAL data, and a pg_dump of the Keycloak
database — and then drives the shipped migrator inside the project's own
one-shot service: preflight, backup, migrate, verify.  The migrator advances
the installed revision last, so a partial state keeps serving disabled and a
rerun under the lock is idempotent.

Before any new write, a failure can restore the complete matched snapshot
offline; after a new attempt, reconciliation is required and every new spend
is preserved before recovery.  The legacy stack must never be restarted with
a stale replay snapshot.

Secrets never travel in argv, and nothing is printed from the databases or
keys: the backup manifest records identifiers and fingerprints only.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE_FILES = "deploy/docker/compose.yaml:deploy/docker/compose.interactive.yaml:deploy/docker/compose.delegated.yaml"
# Components that can serve (or route to) the old direct write route. They must
# be stopped and unable to auto-restart before the migration touches volumes.
WRITE_PATH_SERVICES = ("mcp", "edge", "admin-gateway", "mcp-relay", "keycloak")


def compose_prefix(project: str, port: int) -> tuple[list[str], dict[str, str]]:
    prefix = ["docker", "compose", "-p", project,
              "-f", "deploy/docker/compose.yaml",
              "-f", "deploy/docker/compose.interactive.yaml",
              "-f", "deploy/docker/compose.delegated.yaml"]
    environment = {**os.environ, "COMPOSE_PROJECT_NAME": project, "KC_MCP_DEMO_PORT": str(port), "COMPOSE_FILE": COMPOSE_FILES}
    return prefix, environment


def run(prefix: list[str], environment: dict, *args: str, timeout: int = 300) -> str:
    # S603/S607: argv-list exec (no shell) of the docker CLI; the prefix is built
    # from constants and the operator-supplied project name, never from a shell.
    process = subprocess.run(prefix + list(args), cwd=ROOT, env=environment,  # noqa: S603
                             text=True, capture_output=True, check=False, timeout=timeout)
    if process.returncode:
        # stdout can carry database or key material and is never printed; stderr
        # from the docker CLI or the in-container command is diagnostic-safe.
        detail = (process.stderr or "").strip()[-1200:]
        raise RuntimeError(
            f"docker command failed with exit status {process.returncode}: {detail or '(no stderr)'}")
    return process.stdout


def container_states(prefix: list[str], environment: dict) -> dict[str, str]:
    raw = run(prefix, environment, "ps", "--all", "--format", "{{.Name}} {{.State}}")
    states = {}
    for line in raw.splitlines():
        name, _, state = line.strip().partition(" ")
        if name:
            states[name] = state
    return states


def write_path_containers(states: dict[str, str]) -> list[str]:
    return [
        name for name, state in states.items()
        if state == "running" and any(f"-{service}-" in name or name.endswith(f"-{service}") for service in WRITE_PATH_SERVICES)
    ]


def stopped_write_path_containers(states: dict[str, str]) -> list[str]:
    return [
        name for name in states
        if any(f"-{service}-" in name or name.endswith(f"-{service}") for service in WRITE_PATH_SERVICES)
    ]


def image_ids(prefix: list[str], environment: dict) -> dict[str, str]:
    manifest = {}
    for service in ("mcp", "keycloak", "postgres"):
        container = run(prefix, environment, "ps", "--all", "-q", service).strip()
        if not container or "\n" in container:
            raise RuntimeError(f"Cannot identify exactly one {service} container")
        manifest[service] = run(["docker"], environment, "inspect", "--format", "{{.Image}}", container).strip()
        if not manifest[service].startswith("sha256:"):
            raise RuntimeError(f"Cannot identify the {service} container image")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--project", required=True)
    parser.add_argument("--port", type=int, default=49448)
    parser.add_argument("--backup-dir", default=None)
    args = parser.parse_args()

    prefix, environment = compose_prefix(args.project, args.port)
    try:
        states = container_states(prefix, environment)
    except RuntimeError as exc:
        print(f"Cannot inspect the project: {exc}", file=sys.stderr)
        return 2
    if not states:
        print(f"Project {args.project} has no containers; nothing to migrate.", file=sys.stderr)
        return 2

    blocking = write_path_containers(states)
    if blocking:
        print(f"Refusing to migrate a live installation: {', '.join(sorted(blocking))} still running. "
              "Drain and stop MCP and the write-path components first (see the runbook).", file=sys.stderr)
        return 2
    # Disable auto-restart on the stopped write-path components so nothing can
    # resurrect the old listener during maintenance.
    for container in stopped_write_path_containers(states):
        run(["docker"], environment, "update", "--restart=no", container)
        policy = run(["docker"], environment, "inspect", "--format", "{{.HostConfig.RestartPolicy.Name}}", container).strip()
        if policy != "no":
            raise RuntimeError("Could not fence a stopped service's restart policy")

    if write_path_containers(container_states(prefix, environment)):
        raise RuntimeError("A fenced service restarted during migration preflight")

    postgres_up = any("-postgres-" in name and state == "running" for name, state in states.items())
    if not postgres_up:
        print("Refusing without a running postgres for the matched Keycloak database backup; "
              "start postgres only.", file=sys.stderr)
        return 2

    backup_dir = (Path(args.backup_dir) if args.backup_dir else \
        ROOT / f"migration-backup-{args.project}-{time.strftime('%Y%m%d-%H%M%S')}"
    ).resolve()
    if backup_dir.exists() and any(backup_dir.iterdir()):
        print(f"Backup directory {backup_dir} exists and is not empty; choose a new one.", file=sys.stderr)
        return 2
    backup_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(backup_dir, 0o700)

    manifest = {
        "project": args.project,
        "port": args.port,
        "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
        "images": image_ids(prefix, environment),
    }
    try:
        if postgres_up:
            # /tmp inside the postgres image is a tmpfs the daemon's copy API
            # cannot read back, so stream the dump to the host over stdout
            # instead of writing a file in the container and copying it out.
            dump_path = backup_dir / "keycloak-db.dump"
            with dump_path.open("wb") as dump_fh:
                dump = subprocess.run(  # noqa: S603, S607
                    prefix + ["exec", "-T", "postgres", "sh", "-ec",
                              'export PGPASSWORD=$(cat /run/db-secret/application-password); '
                              'exec pg_dump -h 127.0.0.1 -U keycloak -d keycloak -Fc'],
                    cwd=ROOT, env=environment, stdout=dump_fh,
                    stderr=subprocess.PIPE, check=False, timeout=600)
            if dump.returncode:
                raise RuntimeError(
                    f"pg_dump failed with exit status {dump.returncode}: "
                    f"{(dump.stderr or b'').decode(errors='replace').strip()[-800:]}")
            os.chmod(dump_path, 0o600)
            manifest["keycloak_db_dump"] = True
        with tempfile.TemporaryDirectory(prefix="migration-overlay-") as overlay_dir:
            overlay = Path(overlay_dir) / "backup-mount.yaml"
            overlay.write_text(f"services:\n  migrator:\n    volumes:\n      - {json.dumps(str(backup_dir) + ':/backup')}\n")
            for stage in ("preflight", "backup", "migrate", "verify"):
                output = run(prefix + ["-f", str(overlay)], environment,
                             "run", "--rm", "--no-deps", "migrator", "--stage", stage, timeout=900)
                print(f"[{stage}] {output.strip()}")
                if stage == "preflight":
                    for field in output.strip().splitlines()[0].split():
                        key, _, value = field.partition("=")
                        if key in ("origin", "revision", "key_fingerprint"):
                            manifest[key] = value
    finally:
        manifest_path = backup_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True))
        os.chmod(manifest_path, 0o600)

    print(f"Migration complete. Matched backup: {backup_dir}")
    print("Next: follow the maintenance start and readiness checks in docs/runbooks/migrate-approval-gateway.md.")
    return 0


if __name__ == "__main__":
    # Serialize the complete host-side sequence, including pg_dump and all
    # one-shot stages. The volume lock independently protects the mutation.
    lock_dir = Path(tempfile.gettempdir()) / f"kc-approval-migration-{os.getuid()}"
    lock_dir.mkdir(mode=0o700, exist_ok=True)
    if lock_dir.is_symlink() or lock_dir.stat().st_uid != os.getuid() or lock_dir.stat().st_mode & 0o077:
        raise SystemExit("Unsafe migration lock directory")
    with (lock_dir / "all-projects.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("Another migration holds the host lock") from None
        raise SystemExit(main())
