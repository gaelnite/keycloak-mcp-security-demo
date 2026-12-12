# Runbook: migrate a delegated install to the approved-write gateway (revision 3 → 4)

This is a coordinated, offline upgrade. The private Admin gateway no longer accepts direct
user `PUT` requests; the approved locale write now travels through one envelope route to the
gateway's Unix socket, and approval replay state moves into the gateway's durable store.
**Mixed versions are unsupported.** Only revision 3 to 4 migration is supported. An older installation refuses to serve until this
migration completes, so a partial state keeps serving disabled.

The entry point is `scripts/migrate-approval-gateway.py`; the migrator itself ships in the
demo-tools image (`deploy/docker/migrate.py`) and runs as a one-shot `migrator` service with
no network. Both are driven while the installation is stopped.

## Before you start

- Use the exact project name, Compose file list and HTTPS origin that created the installation.
- Build the upgraded images with `docker compose build mcp bootstrap` before the maintenance window.
- Stop Keycloak and keep `postgres` running for the matched Keycloak database dump.
- The signer key, the audit history (`decisions.jsonl`) and the trust material never move.

## Procedure

1. **Drain and stop the write path.** Stop clients, then stop the components that can serve or
   route to the old write route:

   ```sh
   docker compose -p <project> -f deploy/docker/compose.yaml \
     -f deploy/docker/compose.interactive.yaml -f deploy/docker/compose.delegated.yaml \
     stop mcp edge admin-gateway mcp-relay keycloak
   ```

2. **Migrate.** The script refuses a live write path, disables auto-restart on the stopped
   write-path containers, takes the matched backup, and drives preflight → backup → migrate →
   verify under an exclusive lock:

   ```sh
   python scripts/migrate-approval-gateway.py --project <project> --port <port>
   ```

   The backup directory (default `migration-backup-<project>-<timestamp>/`, mode 0700) holds a
   tar of every installation volume, a consistent SQLite capture of the legacy replay database
   including committed WAL data, `keycloak-db.dump`, and a `manifest.json` with the project,
   port, image IDs, installed origin, revision and key fingerprint. No secrets are printed.

3. **Start the upgraded gateway while clients are drained.** Use the same project name and
   Compose files from step 1 for each command. Verify the installed inputs with the upgraded
   bootstrap, then restart the existing Keycloak container and wait for it to be healthy.
   Keeping the existing PostgreSQL container preserves its database connections and state.

   ```sh
   docker compose run -T --rm --no-deps bootstrap
   docker start "$(docker compose ps -aq keycloak)"
   docker compose ps keycloak
   ```

4. **Verify readiness and restore service.**

   ```sh
   docker compose up -d --no-deps --wait --wait-timeout 240 mcp-relay edge admin-gateway
   docker compose exec -T admin-gateway curl -fsS --cacert /trust/edge-ca.pem \
     https://localhost:8801/__gateway_readiness
   docker compose up -d --no-deps --wait --wait-timeout 240 mcp
   ```

   Confirm the gateway reports the expected protocol with its socket, store and clock ready.
   Verify a scoped read and one operator-approved fixture write, then admit traffic. Run
   `scripts/verify-delegation.py` and `scripts/verify-upgrade-migration.py` only on disposable
   projects. Their acceptance cases deliberately interrupt the gateway and replay store.

## What the migration guarantees

- Every legacy consumed id and its exact expiry is imported transactionally; source and
  destination sets and expiries are verified before the import is marked complete.
- The signer identity is preserved: preflight proves the operator key corresponds to the
  mounted public key. The gateway checks the key fingerprint and replay database identity
  against the read-only installation binding at startup and before each write.
- The installed revision advances **last**, after rendered configuration, gateway store and
  replay import all verify. Rerunning under the lock is idempotent.
- A missing legacy replay database is ambiguous; migration aborts and requires a valid backup.

## Failure and recovery

- **Migration fails midway:** nothing serves (bootstrap fences the revision). Fix the cause and
  rerun step 2; prior steps re-verify idempotently.
- **Roll back before any new write:** stop the stack, restore the complete matched snapshot from
  the backup directory into the project's volumes offline, then start the *old* image. Never
  restart the legacy stack with a stale replay snapshot.
- **After a new attempt:** recovery must preserve every new spend. An attempt whose outcome is
  `unknown` (lost response, crash, ambiguous upstream failure) blocks further writes to the
  fixture, fresh approvals included. Inspect the fixture and Keycloak Admin events, then record
  the inspection:

  ```sh
  docker compose -p <project> ... exec admin-gateway \
    python /app/mcp/admin_gateway.py --unresolved
  docker compose -p <project> ... exec admin-gateway \
    python /app/mcp/admin_gateway.py --reconcile <ref> --mark applied|rejected --reason <token>
  ```

  Reconciliation never releases a consumed jti: the replay row stays spent forever. The reason
  token is a bounded lowercase identifier (`verified_via_admin_events`, `verified_via_fixture_read`,
  …), never free text.

## Clock evidence

The gateway measures its offset to an independently synchronized HTTPS time source
and writes fresh evidence to the shared `clock-evidence` volume; the operator signer validates
the same file before signing. Missing, stale (>120 s) or skewed (>2 s) evidence disables
signing and writing on both sides. The default is `https://www.google.com/generate_204`;
set `KC_MCP_CLOCK_SOURCE_URL` to an independently operated, synchronized HTTPS endpoint
whose fresh response includes a Date header. Both gateway and signer must use the same URL.
The gateway needs outbound HTTPS and its normal certificate trust store. The endpoint must
not use the same host clock as the gateway. Outages disable signing and writes after expiry.
