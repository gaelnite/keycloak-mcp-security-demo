#!/usr/bin/env python3
"""Live upgrade acceptance for the approved-write gateway (plan §6, Upgrade).

Drives one disposable Compose project through the whole coordinated upgrade:

1. build and start the pinned pre-fix commit (revision 3) from its own worktree;
2. legitimately consume one operator approval there and capture the fixture
   state, the audit history fingerprint and the signer key fingerprint;
3. stop the write path, retag the images to the post-fix build, and run the
   shipped migrator (scripts/migrate-approval-gateway.py) against the volumes;
4. start the post-fix stack and replay the consumed approval **inside its
   90-second validity window**: the migrated id must be refused as replayed;
5. verify the imported row set and expiries, audit continuity, restored reads
   and one fresh approved write;
6. exercise the rerun, a partial-state recovery, and both mixed-version fence
   directions (post-fix code refuses a revision 3 install; pre-fix code refuses
   a revision 4 install);
7. tear the disposable project down and write a redacted evidence file.

No token, proof, key material or database row is printed; the evidence file
records fingerprints, counts, timings, commands and exit codes only.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "mcp"), str(ROOT / "deploy/docker")]

OLD_COMMIT = "d45653817a821dbe77b955e08d85e9d61a667a20"
COMPOSE_FILES = (
    "deploy/docker/compose.yaml",
    "deploy/docker/compose.interactive.yaml",
    "deploy/docker/compose.delegated.yaml",
)
WRITE_PATH_SERVICES = ("mcp", "edge", "admin-gateway", "mcp-relay")
APPROVAL_WINDOW_SECONDS = 90


class Step:
    """One recorded command: argv, exit code and bounded output excerpts."""

    def __init__(self, evidence: dict):
        self.evidence = evidence

    def run(self, argv, *, cwd=ROOT, env=None, input=None, timeout=1800, expect=0, show=False):
        process = subprocess.run(argv, cwd=str(cwd), env=env, input=input, text=True,
                                 capture_output=True, check=False, timeout=timeout)
        record = {"argv": argv, "exit": process.returncode}
        if expect is not None and process.returncode != expect:
            # These commands' stderr carries no secrets by construction; keep the
            # excerpt bounded and never attach stdout of database-reading commands.
            record["stderr"] = process.stderr[-800:]
            self.evidence["steps"].append(record)
            raise AssertionError(
                f"{argv[:4]} exited {process.returncode} (expected {expect}):\n{process.stderr[-800:]}")
        if show and process.stdout:
            record["stdout_tail"] = process.stdout[-400:]
        self.evidence["steps"].append(record)
        return process


def compose(project: str, port: int) -> tuple[list[str], dict[str, str]]:
    environment = {**os.environ, "KC_MCP_DEMO_PORT": str(port), "COMPOSE_FILE": ":".join(COMPOSE_FILES)}
    environment.pop("KC_MCP_COMPOSE_ARGS", None)
    prefix = ["docker", "compose", "-p", project]
    for config in COMPOSE_FILES:
        prefix += ["-f", config]
    return prefix, environment


def decode_proof(proof: str) -> tuple[str, float]:
    _, payload, _ = proof.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    jti, expires = str(claims["jti"]), float(claims["exp"])
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", jti):
        raise AssertionError("the consumed approval id is not safe for the evidence query")
    return jti, expires


def fixture_state(step: Step, prefix, environment) -> str:
    """Persisted fixture identity, enablement, roles and locale — nothing else."""
    from tool_registry import LOCALE_FIXTURE_ID
    return step.run(
        prefix + ["exec", "-T", "postgres", "sh", "-ec",
                  'export PGPASSWORD=$(cat /run/db-secret/application-password); '
                  'exec psql -v ON_ERROR_STOP=1 -Atq -h 127.0.0.1 -U keycloak -d keycloak "$@"', "psql"],
        env=environment,
        input="SELECT u.username, u.enabled, "
              "(SELECT count(*) FROM user_role_mapping m WHERE m.user_id = u.id), "
              "coalesce((SELECT a.value FROM user_attribute a "
              "WHERE a.user_id = u.id AND a.name = 'locale' LIMIT 1), '') "
              f"FROM user_entity u WHERE u.id = '{LOCALE_FIXTURE_ID}'").stdout.strip()


def capture_audit(step: Step, prefix, environment) -> dict:
    """Fingerprint and line count of the audit history; absent before first use."""
    raw = step.run(
        prefix + ["exec", "-T", "mcp", "sh", "-ec",
                  'if test -f /approvals/decisions.jsonl; then '
                  'sha256sum /approvals/decisions.jsonl | cut -d" " -f1; '
                  'wc -l < /approvals/decisions.jsonl; '
                  'else echo absent 0; fi'],
        env=environment).stdout.split()
    return {"sha256": raw[0], "lines": int(raw[1])}


def read_gateway_store(step: Step, prefix, environment) -> dict:
    """The gateway's durable store, read-only from inside the writer. Ids are
    reduced to fingerprints here so no raw database content is recorded."""
    script = ("import hashlib, json, sqlite3\n"
              "db = sqlite3.connect('file:/gateway-state/gateway.sqlite3?mode=ro', uri=True)\n"
              "used = {hashlib.sha256(jti.encode()).hexdigest()[:16]: {'expires': float(expires)}\n"
              "        for jti, expires in db.execute('SELECT jti, expires FROM used')}\n"
              "meta = dict(db.execute('SELECT key, value FROM meta'))\n"
              "print(json.dumps({'used': used, 'meta': meta}))\n")
    return json.loads(step.run(prefix + ["exec", "-T", "admin-gateway", "python", "-c", script],
                               env=environment).stdout)


def rewind_marker(step: Step, prefix, environment, revision: str) -> None:
    step.run(prefix + ["run", "--rm", "--no-deps", "--entrypoint", "sh", "migrator", "-c",
                       f"printf '{revision}\\n' > /install/state/edge-config-revision"],
             env=environment, timeout=120)


def docker_state(step: Step, container: str) -> dict:
    process = step.run(["docker", "inspect", container, "--format", "{{.State.Running}} {{.State.ExitCode}}"],
                       expect=None)
    if process.returncode != 0 or not process.stdout.strip():
        return {"running": False, "exit": None, "missing": True}
    running, _, exit_code = process.stdout.strip().partition(" ")
    return {"running": running == "true", "exit": int(exit_code or 0), "missing": False}


def wait_until_serving(step: Step, prefix, environment, port: int, ca: Path) -> None:
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        gateway = step.run(
            prefix + ["exec", "-T", "edge", "sh", "-ec",
                      'curl -s -o /dev/null -w "%{http_code}" --max-time 2 '
                      "http://127.0.0.1:8802/__gateway_readiness || true"],
            env=environment).stdout.strip()
        try:
            with httpx.Client(verify=str(ca), timeout=3) as client:
                health = client.get(f"https://localhost:{port}/healthz").status_code
                # /healthz is answered by edge alone. The login path is
                # edge -> Keycloak's OIDC endpoints, so also confirm the proxied
                # Keycloak route answers: an empty token request gets 400 once the
                # proxy and Keycloak are warm, and 5xx (or a connection error)
                # while edge is still reconnecting its upstream after a restart.
                token = client.post(
                    f"https://localhost:{port}/realms/lab/protocol/openid-connect/token",
                    data={}, timeout=3).status_code
        except httpx.HTTPError:
            health = 0
            token = 0
        if gateway == "200" and health == 200 and 0 < token < 500:
            return
        time.sleep(1)
    raise AssertionError("the post-fix stack did not become ready within 180s")


def run_upgrade(step: Step, args, evidence: dict, worktree: Path) -> None:
    project, port = args.project, args.port
    prefix, environment = compose(project, port)
    old_env = {**environment, "COMPOSE_PROJECT_NAME": project}

    # -- 1. the pinned pre-fix install ------------------------------------------------
    if not worktree.is_dir():
        step.run(["git", "worktree", "add", "--detach", str(worktree), OLD_COMMIT])
    head = step.run(["git", "rev-parse", "HEAD"], cwd=worktree).stdout.strip()
    assert head == OLD_COMMIT, f"the pre-fix worktree is at {head}, not {OLD_COMMIT}"
    evidence["old_worktree_head"] = head
    if not args.skip_old_build:
        # bootstrap carries the demo-tools image (shared anchor); mcp carries the
        # runtime image. Both must exist under the project name before the old
        # stack starts and before the new build can be retagged over them.
        step.run(["docker", "compose", "build", "mcp", "bootstrap"], cwd=worktree, env=old_env, timeout=3600)
    step.run(["docker", "compose", "up", "-d", "--wait", "--wait-timeout", "240"],
             cwd=worktree, env=old_env, timeout=900)
    evidence["docker_server"] = step.run(["docker", "info", "--format", "{{.ServerVersion}}"]).stdout.strip()
    evidence["compose_version"] = step.run(["docker", "compose", "version", "--short"]).stdout.strip()

    # -- 2. baseline capture and one legitimate consumption ----------------------------
    from tool_registry import LOCALE_FIXTURE_ID, USER_LOCALE

    baseline_audit = capture_audit(step, prefix, environment)
    baseline_key = step.run(prefix + ["exec", "-T", "mcp", "sha256sum", "/delegate/approval.pub"],
                            env=environment).stdout.split()[0]
    baseline_rows = int(step.run(
        prefix + ["exec", "-T", "mcp", "python", "-c",
                  "import sqlite3; print(sqlite3.connect('/approvals/used.sqlite3')"
                  ".execute('SELECT count(*) FROM used').fetchone()[0])"],
        env=environment).stdout.strip())
    baseline_fixture = fixture_state(step, prefix, environment)
    evidence["baseline"] = {"audit_sha256": baseline_audit["sha256"], "audit_lines": baseline_audit["lines"],
                            "key_fingerprint": baseline_key, "replay_rows": baseline_rows,
                            "fixture": baseline_fixture}

    passwords = json.loads(step.run(
        prefix + ["run", "-T", "--rm", "--no-deps", "desktop-check", "export-fixtures"],
        env=environment).stdout)
    ca_directory = tempfile.TemporaryDirectory(prefix="kc-upgrade-ca-")
    ca = Path(ca_directory.name) / "edge-ca.pem"
    ca.write_text(step.run(prefix + ["exec", "-T", "edge", "cat", "/trust/edge-ca.pem"], env=environment).stdout)
    os.environ["DEMO_CA_FILE"] = str(ca)
    os.environ["DEMO_PORT"] = str(port)
    # desktop_check bakes the origin into module state at import time, so it must
    # be imported only after the port and CA environment are set.
    from desktop_check import HELPDESK, REALM_ADMIN, McpSession, login, tls_client, tool_content

    with tls_client() as http:
        packet, _ = login(passwords, REALM_ADMIN, [USER_LOCALE.scope, "keycloak.users.read"], {USER_LOCALE.scope, "keycloak.users.read"})
        session = McpSession(http, packet["access_token"])
        current = tool_content(session.call("get_user", user_id=LOCALE_FIXTURE_ID))["locale"]
        target = "de" if current != "de" else "fr"
        prompt = tool_content(session.call("set_user_locale", user_id=LOCALE_FIXTURE_ID, locale=target))
        assert "approval is required" in prompt["error"], "the pre-fix install did not require an approval"
        proof = step.run(
            prefix + ["run", "-T", "--rm", "--no-deps", "approval-signer"],
            env=environment, input=json.dumps(prompt["approval_request"])).stdout.strip()
        # The validity window starts when the operator signs; everything after
        # this point — stop, migrate, restart, replay — must fit inside it.
        signed_at = time.time()
        outcome = tool_content(session.call("set_user_locale", user_id=LOCALE_FIXTURE_ID, locale=target, approval=proof))
        assert outcome.get("updated") is True, f"the pre-fix consumption failed: {outcome}"
    jti, expires = decode_proof(proof)
    evidence["consumed"] = {"jti_fingerprint": hashlib.sha256(jti.encode()).hexdigest()[:16],
                            "expires": expires, "locale": target}

    # -- 3. retag to the post-fix build, then stop and migrate -------------------------
    old_mcp = step.run(["docker", "image", "inspect", f"{project}-mcp", "--format", "{{.Id}}"]).stdout.strip()
    step.run(["docker", "tag", old_mcp, f"{project}-mcp:prefixed"])
    step.run(["docker", "tag", f"{args.source_project}-mcp", f"{project}-mcp"])
    step.run(["docker", "tag", f"{args.source_project}-demo-tools", f"{project}-demo-tools"])
    evidence["images"] = {
        "pre_fix_mcp": old_mcp,
        "post_fix_mcp": step.run(["docker", "image", "inspect", f"{project}-mcp", "--format", "{{.Id}}"]).stdout.strip(),
        "post_fix_demo_tools": step.run(["docker", "image", "inspect", f"{project}-demo-tools", "--format", "{{.Id}}"]).stdout.strip(),
    }

    step.run(prefix + ["stop", "--timeout", "1", *WRITE_PATH_SERVICES], env=environment, timeout=120)
    migration = step.run(
        [sys.executable, str(ROOT / "scripts/migrate-approval-gateway.py"), "--project", project, "--port", str(port)],
        timeout=1800, show=True)
    evidence["migration_output"] = migration.stdout
    match = re.search(r"Matched backup: (\S+)", migration.stdout)
    assert match, "the migrator did not report a backup directory"
    evidence["backup_dir"] = match.group(1)
    manifest = json.loads((Path(match.group(1)) / "manifest.json").read_text())
    evidence["backup_manifest"] = {key: manifest.get(key)
                                   for key in ("origin", "revision", "key_fingerprint", "images")}
    assert manifest["key_fingerprint"] == baseline_key, "the migrated key fingerprint differs from the install"
    assert str(manifest["revision"]) == "3", f"the installed revision is {manifest['revision']}, expected 3"

    step.run(prefix + ["up", "-d", "--wait-timeout", "240"], env=environment, timeout=600)
    wait_until_serving(step, prefix, environment, port, ca)

    # -- 4. the migrated replay, inside the validity window ----------------------------
    # The write-path containers were just restarted for the migration; the first
    # login through the freshly reconnected edge->Keycloak proxy can 500 while it
    # warms. Retry the login a bounded number of times so a transient cold proxy
    # does not fail the gate, while keeping the replay inside the signer window.
    replayed = None
    for attempt in range(3):
        try:
            with tls_client() as http:
                packet, _ = login(passwords, REALM_ADMIN, [USER_LOCALE.scope, "keycloak.users.read"], {USER_LOCALE.scope, "keycloak.users.read"})
                session = McpSession(http, packet["access_token"])
                replayed = tool_content(session.call("set_user_locale", user_id=LOCALE_FIXTURE_ID, locale=target, approval=proof))
            break
        except (AssertionError, ValueError, httpx.HTTPError):
            if attempt == 2:
                raise
            time.sleep(1.0)
    elapsed = time.time() - signed_at
    evidence["replay_elapsed_seconds"] = round(elapsed, 1)
    if elapsed > APPROVAL_WINDOW_SECONDS:
        raise AssertionError(
            f"the migration cycle took {elapsed:.0f}s, past the {APPROVAL_WINDOW_SECONDS}s approval window; "
            "re-run to exercise the unexpired migrated replay")
    assert "already been used" in replayed.get("error", ""), \
        f"the migrated approval was not refused as replayed: {replayed}"
    print(f"Migrated replay denied as replayed after {elapsed:.0f}s (window {APPROVAL_WINDOW_SECONDS}s).")

    # -- 5. durable evidence, audit continuity, restored reads, fresh write -------------
    store = read_gateway_store(step, prefix, environment)
    fingerprint = evidence["consumed"]["jti_fingerprint"]
    row = store["used"].get(fingerprint)
    assert row is not None, "the consumed id was not imported into the gateway store"
    assert abs(row["expires"] - expires) < 1e-6, "the imported expiry differs from the consumed approval's"
    assert store["meta"]["imported_count"] == str(baseline_rows + 1), \
        f"imported_count {store['meta'].get('imported_count')} != baseline+1"
    assert store["meta"]["key_fingerprint"] == baseline_key
    assert store["meta"]["gateway_config_revision"] == "4"
    assert store["meta"]["imported_from_revision"] == "3"
    assert store["meta"].get("imported_evidence") is None, "a consumed install must not import as fresh-unused"

    audit_migrated = capture_audit(step, prefix, environment)
    assert audit_migrated["sha256"] == baseline_audit["sha256"], "the migration altered the audit history"
    assert audit_migrated["lines"] == baseline_audit["lines"], "the migration altered the audit history"
    fields = baseline_fixture.split("|")
    assert fixture_state(step, prefix, environment) == "|".join(fields[:3] + [target]), \
        "the consumed locale did not persist exactly through the migration"

    with tls_client() as http:
        reader_packet, _ = login(passwords, HELPDESK, ["users.read"], {"users.read"})
        reader_session = McpSession(http, reader_packet["access_token"])
        listed = tool_content(reader_session.call("list_users"))
        assert any(item.get("username") == HELPDESK for item in listed), "projected reads did not recover"
        fixture = tool_content(reader_session.call("get_user", user_id=LOCALE_FIXTURE_ID))
        assert fixture["locale"] == target, "the consumed locale did not survive the migration"
        writer_packet, _ = login(passwords, REALM_ADMIN, [USER_LOCALE.scope, "keycloak.users.read"], {USER_LOCALE.scope, "keycloak.users.read"})
        writer = McpSession(http, writer_packet["access_token"])
        back = "de" if target != "de" else "fr"
        fresh_prompt = tool_content(writer.call("set_user_locale", user_id=LOCALE_FIXTURE_ID, locale=back))
        assert "approval is required" in fresh_prompt["error"]
        fresh_proof = step.run(
            prefix + ["run", "-T", "--rm", "--no-deps", "approval-signer"],
            env=environment, input=json.dumps(fresh_prompt["approval_request"])).stdout.strip()
        fresh_outcome = tool_content(writer.call("set_user_locale", user_id=LOCALE_FIXTURE_ID, locale=back,
                                                 approval=fresh_proof))
        assert fresh_outcome.get("updated") is True, f"the post-fix write failed: {fresh_outcome}"
        fresh_replay = tool_content(writer.call("set_user_locale", user_id=LOCALE_FIXTURE_ID, locale=back,
                                                approval=fresh_proof))
        assert "already been used" in fresh_replay.get("error", ""), "the fresh approval replayed"
    audit_final = capture_audit(step, prefix, environment)
    assert audit_final["lines"] > baseline_audit["lines"], "the post-fix write appended no audit record"
    raw_audit = step.run(prefix + ["exec", "-T", "mcp", "cat", "/approvals/decisions.jsonl"], env=environment).stdout
    subjects = {json.loads(line)["principal"] for line in raw_audit.splitlines() if line.strip()}
    assert len(subjects) == 1, "the audit history spans more than one human subject"
    evidence["audit_continuity"] = {
        "lines_before": baseline_audit["lines"], "lines_after": audit_final["lines"],
        "subject_fingerprints": sorted(hashlib.sha256(subject.encode()).hexdigest()[:16] for subject in subjects),
    }
    print("Imported row, audit continuity, restored reads and a fresh approved write all verified.")

    # -- 6. rerun, partial recovery and both fence directions --------------------------
    step.run(prefix + ["stop", "--timeout", "1", *WRITE_PATH_SERVICES], env=environment, timeout=120)
    rerun = step.run(
        [sys.executable, str(ROOT / "scripts/migrate-approval-gateway.py"), "--project", project, "--port", str(port)],
        timeout=900, show=True)
    assert "already at the current revision" in rerun.stdout, "the migrator rerun was not a no-op"
    evidence["rerun_output"] = rerun.stdout

    rewind_marker(step, prefix, environment, "3")
    partial = step.run(
        [sys.executable, str(ROOT / "scripts/migrate-approval-gateway.py"), "--project", project, "--port", str(port)],
        timeout=900, show=True)
    assert "from revision 3 to 4" in partial.stdout, "the partial-state rerun did not complete the migration"
    evidence["partial_recovery"] = partial.stdout
    step.run(prefix + ["up", "-d", "--wait", "--wait-timeout", "240"], env=environment, timeout=600)

    # Fence (a): the post-fix image refuses a revision 3 install.
    step.run(prefix + ["down", "--remove-orphans"], env=environment, timeout=300)
    rewind_marker(step, prefix, environment, "3")
    step.run(prefix + ["up", "-d", "--wait-timeout", "60"], env=environment, timeout=300, expect=None)
    bootstrap_state = docker_state(step, f"{project}-bootstrap-1")
    assert bootstrap_state["exit"] not in (0, None), "the post-fix image started a revision 3 install"
    logs = step.run(["docker", "logs", f"{project}-bootstrap-1"], expect=None)
    refusal = (logs.stderr + logs.stdout)[-400:]
    assert "revision" in refusal.lower(), "the bootstrap refusal did not explain the revision fence"
    assert not docker_state(step, f"{project}-mcp-1")["running"], "MCP served a refused revision 3 install"
    evidence["fence_post_fix_refuses_rev3"] = {"exit": bootstrap_state["exit"], "refusal": refusal}
    rewind_marker(step, prefix, environment, "4")
    step.run(prefix + ["up", "-d", "--wait", "--wait-timeout", "240"], env=environment, timeout=600)

    # Fence (b): the pre-fix image refuses a revision 4 install.
    step.run(prefix + ["down", "--remove-orphans"], env=environment, timeout=300)
    step.run(["docker", "tag", f"{project}-mcp:prefixed", f"{project}-mcp"])
    step.run(prefix + ["up", "-d", "--wait-timeout", "60"], env=environment, timeout=300, expect=None)
    bootstrap_state = docker_state(step, f"{project}-bootstrap-1")
    assert bootstrap_state["exit"] not in (0, None), "the pre-fix image started a revision 4 install"
    logs = step.run(["docker", "logs", f"{project}-bootstrap-1"], expect=None)
    refusal = (logs.stderr + logs.stdout)[-400:]
    assert "revision" in refusal.lower(), "the pre-fix refusal did not explain the revision fence"
    assert not docker_state(step, f"{project}-mcp-1")["running"], "the pre-fix stack served a revision 4 install"
    evidence["fence_pre_fix_refuses_rev4"] = {"exit": bootstrap_state["exit"], "refusal": refusal}
    step.run(["docker", "tag", evidence["images"]["post_fix_mcp"], f"{project}-mcp"])
    step.run(prefix + ["up", "-d", "--wait", "--wait-timeout", "240"], env=environment, timeout=600)
    wait_until_serving(step, prefix, environment, port, ca)
    print("Both mixed-version directions were refused; the post-fix install serves again.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--project", required=True, help="disposable Compose project for the upgrade")
    parser.add_argument("--port", type=int, default=49447)
    parser.add_argument("--source-project", required=True,
                        help="project whose post-fix images (same code) should be retagged into this project")
    parser.add_argument("--evidence", default=None, help="redacted evidence JSON path")
    parser.add_argument("--keep", action="store_true", help="keep the pre-fix worktree and volumes on success")
    parser.add_argument("--skip-old-build", action="store_true",
                        help="resume: the pre-fix images are already built")
    args = parser.parse_args()

    evidence: dict = {
        "commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True,
                                 capture_output=True).stdout.strip(),
        "old_commit": OLD_COMMIT,
        "project": args.project,
        "port": args.port,
        "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "steps": [],
    }
    step = Step(evidence)
    worktree = Path.home() / "worktrees/keycloak-mcp-security-demo/pre-fix-d456538"
    succeeded = False
    try:
        run_upgrade(step, args, evidence, worktree)
        succeeded = True
    finally:
        if succeeded and not args.keep:
            prefix, environment = compose(args.project, args.port)
            step.run(prefix + ["down", "-v", "--remove-orphans"], env=environment, timeout=300, expect=None)
            subprocess.run(["git", "worktree", "remove", "--force", str(worktree)], cwd=ROOT,
                           capture_output=True, text=True, check=False)
            subprocess.run(["git", "worktree", "prune"], cwd=ROOT, capture_output=True, text=True, check=False)
            evidence["cleaned_up"] = True
        evidence["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        path = Path(args.evidence) if args.evidence else \
            Path(tempfile.gettempdir()) / f"kc-upgrade-evidence-{args.project}.json"
        path.write_text(json.dumps(evidence, indent=2, sort_keys=True))
        os.chmod(path, 0o600)
        print(f"Evidence: {path}")
    return 0 if succeeded else 1


if __name__ == "__main__":
    raise SystemExit(main())