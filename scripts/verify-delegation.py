#!/usr/bin/env python3
"""Exercise the delegated profile end to end: the single approved write route,
durable one-use approvals across restarts, isolation of the private writer,
indeterminate outcomes with operator reconciliation, and the rate limiter."""

from __future__ import annotations

import argparse
import ast
import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "mcp"), str(ROOT / "deploy/docker")]

from delegation import ADMIN_CHECK_PATH, ADMIN_CHECK_PORT
from desktop_oauth import DESKTOP_CLIENT_ID
from tool_registry import CLIENTS_READ, LOCALE_FIXTURE_ID, USER_LOCALE, USERS_READ

OLD_WRITE_ROUTE = "/admin/realms/lab/users/" + LOCALE_FIXTURE_ID


class Compose:
    """docker compose wrapper. invoke() raises on failure; run() reports status.

    KC_MCP_COMPOSE_ARGS is read on every call, so a phase can append a local
    overlay file (fault injection, clock override) without editing the repo's
    compose files, then clear it again.
    """

    def __init__(self, project, port):
        self.project = project
        self.port = port
        self.environment = {**os.environ, "KC_MCP_DEMO_PORT": str(port)}

    @property
    def command(self):
        prefix = ["docker", "compose", "-p", self.project, "-f", "deploy/docker/compose.yaml",
                  "-f", "deploy/docker/compose.interactive.yaml", "-f", "deploy/docker/compose.delegated.yaml"]
        extra = os.environ.get("KC_MCP_COMPOSE_ARGS", "").strip()
        if extra:
            prefix += extra.split(" ")
        return prefix

    def run(self, *args, input=None):
        return subprocess.run(self.command + list(args), cwd=ROOT, env=self.environment,
                              input=input, text=True, capture_output=True, check=False, timeout=180)

    def invoke(self, *args, input=None):
        process = self.run(*args, input=input)
        if process.returncode:
            # Commands never carry secrets in argv. Stdin and stdout can carry
            # an approval artifact or a test token and are never printed here.
            raise RuntimeError(f"Compose {args[0]} failed with exit status {process.returncode}")
        return process.stdout


def exercise(gate, directory):
    from desktop_check import (BASE, HELPDESK, REALM_ADMIN, McpSession, login,
                               scope_required, tls_client, tool_content)

    def op(*args, input=None):
        return gate.invoke("run", "-T", "--rm", "--no-deps", *args, input=input)

    def op_status(*args, input=None):
        return gate.run("run", "-T", "--rm", "--no-deps", *args, input=input)

    def edge_status(port):
        # Ask a loopback listener from inside the edge network namespace, where nginx and
        # the checker live. The || keeps a refused connection reporting status 000 instead
        # of failing the run: unreachability is sometimes the assertion. The
        # admin-gateway container shares the namespace and carries curl.
        return gate.invoke(
            "exec", "-T", "admin-gateway", "sh", "-ec",
            'curl -s -o /dev/null -w "%{http_code}" --max-time 2 "$1" || true', "sh", f"http://127.0.0.1:{port}{ADMIN_CHECK_PATH}",
        ).strip()

    def mcp_curl(url):
        # Ask from inside MCP's own network namespace. The || keeps a refused connection
        # reporting status 000 instead of failing the run: unreachability is the point.
        return gate.invoke(
            "exec", "-T", "mcp", "sh", "-ec",
            'curl -s -o /dev/null -w "%{http_code}" --max-time 3 --cacert /trust/edge-ca.pem "$1" || true', "sh", url,
        ).strip()

    def removed_route_put(token):
        # The removed direct PUT route, attempted from MCP's own namespace through
        # the relay with a live exchanged writer bearer. The token travels on
        # stdin only — never in argv, never in a log.
        script = (
            'read -r probe_token; '
            'curl -s -o /dev/null -w "%{http_code}" --max-time 5 --cacert /trust/edge-ca.pem '
            '-X PUT -H "Authorization: Bearer $probe_token" -H "Content-Type: application/json" '
            '--data \'{"attributes":{"locale":["fr"]}}\' "$1" || true'
        )
        process = gate.run("exec", "-T", "mcp", "sh", "-ec", script, "sh",
                           "https://localhost:8801" + OLD_WRITE_ROUTE, input=token + "\n")
        assert process.returncode == 0, "the relay-side PUT attempt could not run"
        return process.stdout.strip()

    def db_query(sql):
        return gate.invoke(
            "exec", "-T", "postgres", "sh", "-ec",
            'export PGPASSWORD=$(cat /run/db-secret/application-password); '
            'exec psql -v ON_ERROR_STOP=1 -Atq -h 127.0.0.1 -U keycloak -d keycloak "$@"', "psql",
            input=sql).strip()

    def fixture_state():
        # Observe persisted user data, exact role mappings and attribute values
        # independently of the MCP projection.
        return json.loads(db_query(
            "SELECT jsonb_build_object('user', to_jsonb(u), "
            "'roles', (SELECT jsonb_agg(m.role_id ORDER BY m.role_id) "
            "FROM user_role_mapping m WHERE m.user_id = u.id), "
            "'attributes', (SELECT jsonb_agg(jsonb_build_array(a.name, a.value) ORDER BY a.name, a.value) "
            "FROM user_attribute a WHERE a.user_id = u.id AND a.name <> 'locale'), "
            "'locale', (SELECT jsonb_agg(a.value ORDER BY a.value) FROM user_attribute a "
            "WHERE a.user_id = u.id AND a.name = 'locale')) "
            f"FROM user_entity u WHERE u.id = '{LOCALE_FIXTURE_ID}'"))

    def all_update_events():
        # Every successful UPDATE against the fixture from any client or actor —
        # the broadest observer that "nothing was written" was actually written.
        return int(db_query(
            "SELECT count(*) FROM admin_event_entity "
            f"WHERE resource_path = 'users/{LOCALE_FIXTURE_ID}' "
            "AND operation_type = 'UPDATE' AND error IS NULL"))

    def gateway_sql(statement):
        # Read the gateway's durable store from inside the writer, which alone
        # may open it. Read-only URI so the observer can never mutate state.
        script = ("import ast, sqlite3, sys\n"
                  "db = sqlite3.connect('file:/gateway-state/gateway.sqlite3?mode=ro', uri=True)\n"
                  "print(db.execute(sys.argv[1]).fetchall())\n")
        error = ""
        for _ in range(6):
            process = gate.run("exec", "-T", "admin-gateway", "python", "-c", script, statement)
            if process.returncode == 0:
                return ast.literal_eval(process.stdout.strip())
            error = process.stderr.strip()
            time.sleep(0.5)
        raise RuntimeError(f"gateway store query failed: {error}")

    def spent():
        # Durable spend count: attempt rows are never pruned inside a run window.
        return int(gateway_sql("SELECT count(*) FROM attempts")[0][0])

    def wait_for(observer, expected, *, timeout=20):
        # Keycloak can commit the Admin event row slightly after the write
        # answer reaches the caller; poll until the count matches so a lagging
        # commit never masquerades as a missing (or extra) write.
        deadline = time.monotonic() + timeout
        observed = observer()
        while observed != expected and time.monotonic() < deadline:
            time.sleep(0.5)
            observed = observer()
        return observed

    def open_attempts():
        raw = gate.invoke("exec", "-T", "admin-gateway", "python", "/app/mcp/admin_gateway.py", "--unresolved")
        return json.loads(raw)

    def reconcile(ref, mark, reason):
        raw = gate.invoke("exec", "-T", "admin-gateway", "python", "/app/mcp/admin_gateway.py",
                          "--reconcile", ref, "--mark", mark, "--reason", reason)
        return json.loads(raw)

    def container_status():
        return gate.run("ps", "--format", "{{.Status}}", "admin-gateway").stdout.strip()

    def docker_inspect_mounts(container):
        # Plain docker CLI: compose has no inspect verb, and the mount list is
        # the evidence the isolation assertions are made of.
        process = subprocess.run(["docker", "inspect", container, "--format", "{{json .Mounts}}"],
                                 text=True, capture_output=True, check=False, timeout=60)
        assert process.returncode == 0, f"cannot inspect {container}"
        return json.loads(process.stdout)

    def wait_gateway_healthy(timeout=120):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if "healthy" in container_status():
                return
            time.sleep(1)
        raise RuntimeError(f"admin-gateway did not become healthy: {container_status()}")

    def overlay(name, service, **env):
        path = Path(directory) / name
        path.write_text(
            "services:\n"
            f"  {service}:\n"
            "    environment:\n"
            + "".join(f"      {key}: {json.dumps(str(value))}\n" for key, value in env.items())
        )
        return str(path)

    def with_overlay(path, *args):
        os.environ["KC_MCP_COMPOSE_ARGS"] = f"-f {path}" if path else ""
        try:
            return gate.invoke(*args)
        finally:
            os.environ["KC_MCP_COMPOSE_ARGS"] = ""

    def recreate_gateway(overlay_path=None):
        with_overlay(overlay_path, "up", "-d", "--force-recreate", "admin-gateway")

    def drain_rate_window():
        # The writer allows 10 requests per rolling 60 s per actor. Phases that
        # must observe a write's exact outcome start from an empty window.
        time.sleep(61)

    def forge_proof(token):
        # Re-issue the operator's exact claims under a key nobody holds: a
        # structurally perfect token that no gateway can accept. Ed25519 via
        # cryptography — the same stack the signer and verifier use.
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        head, body, _ = token.split(".")
        key = Ed25519PrivateKey.generate()
        signature = base64.urlsafe_b64encode(key.sign(f"{head}.{body}".encode())).rstrip(b"=")
        return f"{head}.{body}.{signature.decode()}"

    def mcp_isolated_from_checker_and_upstream():
        # The check answers in the trusted edge namespace: a bare request there is a
        # denial, because it carries no method/path snapshot to reason about. MCP's own
        # port is not even open on that loopback — the two no longer share a namespace.
        assert edge_status(ADMIN_CHECK_PORT) == "403", "the Admin request checker did not deny a bare request"
        assert edge_status(8800) == "000", "the MCP listener is back inside the edge namespace"
        # From MCP's side the mirror holds: it answers its own port with an
        # authentication challenge — it never served the Admin check — but the checker,
        # the raw Keycloak upstream and even their names are unreachable through the
        # fixed-target relay, which forwards nothing but the demo port and 8801.
        assert mcp_curl(f"http://127.0.0.1:8800{ADMIN_CHECK_PATH}") == "401", "MCP is still answering the Admin request check"
        assert mcp_curl(f"http://127.0.0.1:{ADMIN_CHECK_PORT}{ADMIN_CHECK_PATH}") == "000", "MCP can reach the Admin request checker"
        assert mcp_curl("http://keycloak:8080/") == "000", "MCP can reach the raw Keycloak upstream"
        assert mcp_curl("http://admin-gateway:8802/") == "000", "the checker is addressable on the MCP network"
        # The relay's private Admin route still terminates TLS at the edge, and a request
        # without the gateway's snapshot is a denial there, not a permit.
        assert mcp_curl("https://localhost:8801/admin/realms/lab/users") == "403", "the private gateway accepted an unsnapshotted request through the relay"
        print("MCP's namespace reaches only the relay's two edge routes; the checker and the raw upstream are unreachable from it.")

    def gateway_denies_without_the_checker(session):
        # Fail closed: with no checker listening, the gateway forwards nothing, even for a
        # bearer that was permitted a moment ago. The failed auth subrequest surfaces as an
        # explicit upstream failure through the relay, not as a silent permit or a 200.
        gate.invoke("stop", "admin-gateway")
        try:
            assert mcp_curl("https://localhost:8801/admin/realms/lab/users") == "500", "the private gateway answered while its checker was down"
            denied = tool_content(session.call("list_users"))
            assert isinstance(denied, dict) and "error" in denied, "the private gateway forwarded without a checker"
        finally:
            gate.invoke("up", "-d", "--wait", "--wait-timeout", "120", "admin-gateway")
        # A bare HTTP 200 from the tool call can still carry an MCP tool error, so recovery
        # is only proven by the projected data itself arriving again. The desktop bearer
        # lives 120 seconds and the outage probes consume part of it: use a fresh login so
        # an expiry can never masquerade as a gateway failure.
        fresh, _ = login(passwords, HELPDESK, [USERS_READ.scope], {USERS_READ.scope})
        response = McpSession(http, fresh["access_token"]).call("list_users")
        assert response.status_code == 200
        recovered = [json.loads(entry["text"]) for entry in response.json()["result"]["content"]]
        assert any(user.get("username") == HELPDESK for user in recovered), \
            "the gateway did not restore projected Admin reads after the checker recovered"
        print("The gateway failed closed while the checker container was stopped, and served projected reads again after recovery.")

    def matching_admin_updates():
        raw = db_query("""
SELECT count(*)
FROM admin_event_entity a
JOIN client c ON c.id = a.auth_client_id
JOIN user_entity u ON u.id = a.auth_user_id
WHERE c.client_id = '{requester}' AND u.username = 'demo-realm-admin'
  AND a.operation_type = 'UPDATE' AND a.resource_path = 'users/{fixture}'
  AND a.error IS NULL AND a.representation IS NULL;
""".format(requester=USER_LOCALE.requester_audience(BASE + "/mcp"), fixture=LOCALE_FIXTURE_ID))
        return int(raw)

    def isolation_checks():
        # The write socket exists only inside the edge namespace. It is read-only
        # for nginx's worker, and no other container can even see the path.
        assert gate.run("exec", "-T", "edge", "test", "-S", "/run/gateway-socket/write.sock").returncode == 0, \
            "the write socket is missing from the edge namespace"
        assert gate.run("exec", "-T", "edge", "sh", "-ec", "touch /run/gateway-socket/probe").returncode != 0, \
            "the edge can create files in the socket directory"
        # MCP itself has a shell: ask it directly whether the path exists.
        assert gate.run("exec", "-T", "mcp", "test", "!", "-e", "/run/gateway-socket/write.sock").returncode == 0, \
            "MCP can see the gateway write socket"
        # Every other peer is checked by mount inspection: some images (SPIRE)
        # ship no shell to run a visibility test with, and the mount list is the
        # stronger evidence anyway — a socket path cannot exist without a mount.
        for service in ("mcp-relay", "postgres", "keycloak", "spire-agent", "spire-server"):
            container = gate.run("ps", "-q", service).stdout.strip()
            mounts = docker_inspect_mounts(container)
            assert all(mount["Destination"] != "/run/gateway-socket" for mount in mounts), \
                f"{service} mounts the gateway socket directory"
            assert all("gateway-socket" not in mount.get("Name", "") for mount in mounts), \
                f"{service} mounts the gateway socket volume"
        # The writer holds no workload identity and no delegate configuration:
        # its only credentials are the public approval key, read-only.
        gateway_id = gate.run("ps", "-q", "admin-gateway").stdout.strip()
        mounts = docker_inspect_mounts(gateway_id)
        destinations = {mount["Destination"]: mount for mount in mounts}
        assert "workload-socket" not in {mount.get("Name", "") for mount in mounts}, \
            "the writer mounts a workload identity socket"
        assert "/run/workload" not in destinations, "the writer can reach the Workload API"
        assert "/delegate" not in destinations, "the writer holds delegate configuration"
        assert "/approvals" not in destinations, "the writer holds the approval audit state"
        assert destinations["/approval-key"]["RW"] is False, "the approval key mount is not read-only"
        assert destinations["/gateway-state"]["RW"] is True, "the durable store must be writable by its owner"
        # Ownership and modes: state private to the writer, socket shared with the
        # edge's nginx worker group only.
        listing = gate.invoke("exec", "-T", "admin-gateway", "stat", "-c", "%a %u:%g %n",
                              "/gateway-state", "/gateway-state/gateway.sqlite3",
                              "/run/gateway-socket", "/run/gateway-socket/write.sock",
                              "/approval-key/approval.pub")
        modes = {fields[2]: (fields[0], fields[1]) for fields in (line.split(None, 2) for line in listing.splitlines())}
        assert modes["/gateway-state"] == ("700", "10005:10005"), f"state directory permissions: {modes['/gateway-state']}"
        assert modes["/gateway-state/gateway.sqlite3"][1] == "10005:10005", "the durable store is not writer-owned"
        assert modes["/run/gateway-socket"] == ("750", "10005:10006"), f"socket directory permissions: {modes['/run/gateway-socket']}"
        assert modes["/run/gateway-socket/write.sock"] == ("660", "10005:10006"), f"socket permissions: {modes['/run/gateway-socket/write.sock']}"
        # MCP no longer holds any replay database or replay configuration.
        assert gate.run("exec", "-T", "mcp", "sh", "-ec",
                        "test -z \"$KC_MCP_APPROVAL_REPLAY_DB\" && test ! -e /approvals/used.sqlite3").returncode == 0, \
            "MCP still carries replay state"
        # No credentials in captured logs: the writer logs nothing at all, and the
        # namespaces that see traffic never echo a bearer or a signed approval.
        assert gate.invoke("logs", "admin-gateway").strip() == "", "the writer produced log output"
        logs = gate.invoke("logs", "--no-color", "edge", "mcp", "mcp-relay")
        assert "eyJ" not in logs and not re.search(r"Bearer [A-Za-z0-9_-]{20,}", logs), \
            "a credential-shaped string reached the logs"
        print("Isolation holds: the write socket is edge-only and group-scoped, the writer holds no "
              "workload identity or delegate state, its key is read-only, MCP holds no replay state, "
              "and no credential appears in any log.")

    passwords = json.loads(op("desktop-check", "export-fixtures"))
    users, helpdesk_id = login(passwords, HELPDESK, [USERS_READ.scope], {USERS_READ.scope})
    clients, admin_id = login(passwords, REALM_ADMIN, [CLIENTS_READ.scope], {CLIENTS_READ.scope})
    write, _ = login(passwords, REALM_ADMIN, [USER_LOCALE.scope], {USER_LOCALE.scope})
    empty, _ = login(passwords, REALM_ADMIN, [], set())
    assert helpdesk_id != admin_id
    tokens = {name: packet["access_token"] for name, packet in {
        "users": users, "clients": clients, "write": write, "empty": empty,
    }.items()}
    probe = op("delegation-probe", input=json.dumps({**tokens, "helpdesk_id": helpdesk_id}))
    print(probe.strip())

    def relogin():
        # Access tokens live 120 s. The gateway-outage and restart phases outlast
        # that on slower hosts, so mint fresh ones at every phase boundary rather
        # than turning a runtime artifact into a failed assertion.
        refreshed = {
            "users": login(passwords, HELPDESK, [USERS_READ.scope], {USERS_READ.scope})[0],
            "clients": login(passwords, REALM_ADMIN, [CLIENTS_READ.scope], {CLIENTS_READ.scope})[0],
            "write": login(passwords, REALM_ADMIN, [USER_LOCALE.scope], {USER_LOCALE.scope})[0],
            "empty": login(passwords, REALM_ADMIN, [], set())[0],
        }
        tokens.update({name: packet["access_token"] for name, packet in refreshed.items()})

    relogin()
    with tls_client() as http:
        user_session = McpSession(http, tokens["users"])
        client_session = McpSession(http, tokens["clients"])
        user_session.visible("list_users", "get_user")
        client_session.visible("list_clients", "get_client")
        listed_users = user_session.call("list_users")
        listed_clients = client_session.call("list_clients")
        assert listed_users.status_code == listed_clients.status_code == 200
        users_content = [json.loads(entry["text"]) for entry in listed_users.json()["result"]["content"]]
        clients_content = [json.loads(entry["text"]) for entry in listed_clients.json()["result"]["content"]]
        assert any(item.get("username") == HELPDESK for item in users_content)
        assert any(item.get("clientId") == DESKTOP_CLIENT_ID for item in clients_content)
        assert all(item.keys() <= {"id", "username", "enabled", "locale"} for item in users_content)
        assert all(item.keys() <= {"id", "clientId", "protocol", "enabled"} for item in clients_content)
        assert tool_content(client_session.call("get_client", client_id=DESKTOP_CLIENT_ID))["clientId"] == DESKTOP_CLIENT_ID
        mcp_isolated_from_checker_and_upstream()
        gateway_denies_without_the_checker(user_session)
        assert "not entitled" in tool_content(user_session.call("list_clients"))["error"]
        scope_required(client_session.call("list_users"), USERS_READ)
        assert "outside this grant" in tool_content(client_session.call("list_clients", realm="master"))["error"]
        McpSession(http, tokens["empty"]).visible()
        print("Both selected reads returned projected data through MCP. Ineligible, cross-scope and cross-realm calls were denied.")

        def locale():
            nonlocal user_session

            def read():
                response = user_session.call("get_user", user_id=LOCALE_FIXTURE_ID)
                if "result" not in response.json():
                    return None  # a JSON-RPC error: the bearer is gone
                result = tool_content(response)
                # An expired desktop bearer also surfaces as a tool-level error
                # (HTTP 200 with an error object), not a protocol error.
                return None if "error" in result else result

            result = read()
            if result is None:
                # Mint a fresh read session once rather than surfacing an expiry
                # or a transient denial as a fixture defect.
                relogin()
                user_session = McpSession(http, tokens["users"])
                result = read()
            assert result is not None, "the fixture read kept failing"
            assert result.get("enabled") is False
            return result["locale"]

        def call(session, value, **changes):
            arguments = {"user_id": LOCALE_FIXTURE_ID, "locale": value, **changes}
            return tool_content(session.call("set_user_locale", **arguments))

        def sign(request):
            return op("approval-signer", input=json.dumps(request)).strip()

        # The removed direct PUT route: a live exchanged writer bearer is denied by
        # policy from MCP's own namespace, and nothing about the persisted fixture —
        # user, attributes, roles, events or durable spend — moves.
        relogin()
        write_token = op("delegation-probe", input=json.dumps({**tokens, "emit_write_token": True})).strip()
        state_before = (fixture_state(), all_update_events(), spent())
        status = removed_route_put(write_token)
        assert status == "403", f"the removed direct PUT route answered {status} through the relay"
        assert (fixture_state(), all_update_events(), spent()) == state_before, \
            "the removed-route denial changed persisted state"
        print("The old direct PUT route is denied through the MCP-side relay; persisted user, attribute, role and event state are unchanged.")

        isolation_checks()

        relogin()
        writer = McpSession(http, tokens["write"])
        writer.visible("set_user_locale")
        for legacy_tool, arguments in (
            ("magic_link_create", {"realm": "lab", "user_id": LOCALE_FIXTURE_ID}),
            ("config_cli_apply", {}),
        ):
            response = writer.request("tools/call", {"name": legacy_tool, "arguments": arguments})
            assert response.status_code == 200
            result = response.json()["result"]
            assert result["isError"] is True
            assert f"Unknown tool: {legacy_tool}" in result["content"][0]["text"]
        print("The delegated write session cannot discover or call either legacy write tool.")
        scope_required(writer.call("list_users"), USERS_READ)
        before = locale()
        persisted_before = fixture_state()
        starting_event_count = matching_admin_updates()
        new_locale = "de" if before != "de" else "fr"
        prompt = call(writer, new_locale)
        assert "approval is required" in prompt["error"] and locale() == before
        approval_request = prompt["approval_request"]
        assert "only the demo fixture" in call(writer, new_locale, user_id=helpdesk_id)["error"].lower()
        mismatched = sign({**approval_request, "subject": "oidc:" + "0" * 64})
        assert "different user" in call(writer, new_locale, approval=mismatched)["error"]
        valid = sign(approval_request)
        assert "different user, realm or locale" in call(writer, before, approval=valid)["error"]
        try:
            outcome = call(writer, new_locale, approval=valid)
            assert outcome.get("updated") is True and locale() == new_locale, "The fixture locale did not change"
            assert fixture_state() == {**persisted_before, "locale": [new_locale]}, \
                "The approved write changed persisted fixture data besides locale"
            assert "already been used" in call(writer, new_locale, approval=valid)["error"]
            gate.invoke("restart", "-t", "10", "mcp")
            deadline = time.monotonic() + 40
            while time.monotonic() < deadline:
                try:
                    if http.get(BASE + "/healthz", timeout=2).status_code == 200:
                        break
                except httpx.HTTPError:
                    pass
                time.sleep(0.3)
            else:
                raise RuntimeError("MCP did not recover after restart")
            relogin()
            user_session = McpSession(http, tokens["users"])
            writer = McpSession(http, tokens["write"])
            assert "already been used" in call(writer, new_locale, approval=valid)["error"]
            assert locale() == new_locale
        finally:
            if locale() != before:
                restore = sign(call(writer, before)["approval_request"])
                assert call(writer, before, approval=restore).get("updated") is True and locale() == before
        assert fixture_state() == persisted_before, "The signed restoration did not restore the exact fixture state"
        expected = starting_event_count + 2
        observed = wait_for(matching_admin_updates, expected)
        assert observed == expected, \
            f"the fixture changes recorded {observed - starting_event_count} matching Admin events, expected 2"
        print("The fixture locale changed and was restored. Missing, mismatched and reused approvals were rejected across restart.")
        print("Keycloak recorded the two changes under the human subject and the locale exchange client, without payloads.")

        # A forged signature and a truncated token are refused before Cedar and
        # consume nothing: verification is pure, so a denial never spends an id.
        relogin()
        writer = McpSession(http, tokens["write"])
        value = "de" if locale() != "de" else "fr"
        prompt = call(writer, value)
        request = prompt["approval_request"]
        genuine = sign(request)
        spent_before, events_before = spent(), all_update_events()
        assert "invalid or expired" in call(writer, value, approval=forge_proof(genuine))["error"]
        assert "signed token" in call(writer, value, approval=genuine[:40])["error"]
        # The signer itself refuses to sign any target but the exact fixture, so
        # a mis-targeted proof never exists to be presented at all.
        refused = op_status("approval-signer", input=json.dumps({**request, "target": helpdesk_id}))
        assert refused.returncode != 0, "the signer signed a non-fixture target"
        assert spent() == spent_before and all_update_events() == events_before
        print("Forged, truncated and mis-targeted approvals were denied before any write; zero ids consumed.")

        # Two independent clients present one fresh approval at the same moment:
        # exactly one write, one replay denial, one durable spend. The spent id
        # survives a restart of the writer itself.
        drain_rate_window()
        relogin()
        writer = McpSession(http, tokens["write"])
        raced_locale = "de" if locale() != "de" else "fr"
        prompt = call(writer, raced_locale)
        assert "approval is required" in prompt["error"]
        race_proof = sign(prompt["approval_request"])
        spent_before, events_before = spent(), all_update_events()
        peer, _ = login(passwords, REALM_ADMIN, [USER_LOCALE.scope], {USER_LOCALE.scope})
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(
                lambda token: call(McpSession(http, token), raced_locale, approval=race_proof),
                [tokens["write"], peer["access_token"]],
            ))
        applied = [item for item in outcomes if item.get("updated") is True]
        replayed = [item for item in outcomes if "already been used" in item.get("error", "")]
        assert len(applied) == 1 and len(replayed) == 1, f"concurrent approval outcomes: {outcomes}"
        assert locale() == raced_locale
        assert wait_for(all_update_events, events_before + 1) == events_before + 1
        assert spent() - spent_before == 1
        gate.invoke("restart", "-t", "10", "admin-gateway")
        wait_gateway_healthy()
        relogin()
        writer = McpSession(http, tokens["write"])
        assert "already been used" in call(writer, raced_locale, approval=race_proof)["error"]
        assert all_update_events() == events_before + 1 and spent() == spent_before + 1
        restore = sign(call(writer, before)["approval_request"])
        assert call(writer, before, approval=restore).get("updated") is True and locale() == before
        print("One approval presented twice concurrently produced exactly one write and one replay denial; "
              "the spent id survived a writer restart.")

        def indeterminate_phase(fault, events_delta):
            # Kill the writer at the one instant whose outcome the caller cannot
            # observe: after the durable attempt committed, before the answer
            # returned. The tool call must surface unknown, the attempt must stay
            # open, and every further write must be blocked until an operator
            # inspects and resolves it.
            path = overlay(f"fault-{fault}.yaml", "admin-gateway", KC_MCP_GATEWAY_FAULT=fault)
            drain_rate_window()
            recreate_gateway(path)
            wait_gateway_healthy()
            relogin()
            writer = McpSession(http, tokens["write"])
            value = "de" if locale() != "de" else "fr"
            prompt = call(writer, value)
            proof = sign(prompt["approval_request"])
            spent_before, events_before = spent(), all_update_events()
            open_before = len(open_attempts())
            outcome = call(writer, value, approval=proof)
            assert "unknown" in outcome.get("error", ""), f"fault {fault} did not surface an unknown outcome: {outcome}"
            if events_delta:
                assert wait_for(all_update_events, events_before + events_delta) == events_before + events_delta, \
                    f"fault {fault} changed the upstream event count by the wrong delta"
            else:
                # Nothing was ever sent upstream: let any lagging commit of an
                # earlier phase settle, then the count must still be exactly 0.
                time.sleep(2)
                assert all_update_events() == events_before, \
                    f"fault {fault} changed the upstream event count by the wrong delta"
            # The writer restarts by itself and the attempt stays open across it.
            # (The store is only readable once the writer is back up.)
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline and not container_status().startswith("Up"):
                time.sleep(1)
            wait_gateway_healthy()
            relogin()
            writer = McpSession(http, tokens["write"])
            assert spent() == spent_before + 1 and len(open_attempts()) == open_before + 1, \
                f"fault {fault}: the open attempt did not survive the writer restart"
            # A fresh approval is blocked while the attempt is unresolved, and the
            # original proof stays spent even before inspection.
            blocked_prompt = call(writer, value)
            blocked = call(writer, value, approval=sign(blocked_prompt["approval_request"]))
            assert "unresolved gateway write attempt" in blocked.get("error", ""), \
                f"fault {fault}: an unresolved attempt did not block the next write"
            assert "already been used" in call(writer, value, approval=proof)["error"]
            assert spent() == spent_before + 1
            # Operator inspection gates the next approval: list, then resolve.
            unresolved = open_attempts()
            assert len(unresolved) == open_before + 1 and unresolved[0]["outcome"] == "unknown"
            mark = "rejected" if fault == "pre-send" else "applied"
            resolved = reconcile(unresolved[0]["ref"], mark, "verified_via_admin_events")
            assert resolved["outcome"] == mark and resolved["target"] == LOCALE_FIXTURE_ID
            assert open_attempts() == []
            # With the fault removed, a fresh approval writes again — and the
            # inspected attempt's id never comes back.
            recreate_gateway()
            wait_gateway_healthy()
            relogin()
            writer = McpSession(http, tokens["write"])
            assert "already been used" in call(writer, value, approval=proof)["error"]
            fresh_prompt = call(writer, value)
            assert call(writer, value, approval=sign(fresh_prompt["approval_request"])).get("updated") is True
            assert locale() == value
            restore = sign(call(writer, before)["approval_request"])
            assert call(writer, before, approval=restore).get("updated") is True and locale() == before
            print(f"Fault {fault}: the call surfaced unknown, the attempt stayed open across a writer restart, "
                  f"a fresh approval was blocked until inspection resolved it as {mark}, and writes resumed.")

        indeterminate_phase("pre-send", 0)
        indeterminate_phase("post-apply", 1)

        # A locked or unwritable store fails closed: no write, no spend, and the
        # tool call says the store is unavailable rather than guessing.
        relogin()
        writer = McpSession(http, tokens["write"])
        value = "de" if locale() != "de" else "fr"
        spent_before, events_before = spent(), all_update_events()
        assert gate.run("exec", "-T", "admin-gateway", "chmod", "000", "/gateway-state/gateway.sqlite3").returncode == 0
        try:
            prompt = call(writer, value)
            outcome = call(writer, value, approval=sign(prompt["approval_request"]))
            assert "store is unavailable" in outcome.get("error", ""), f"locked store surfaced: {outcome}"
            assert all_update_events() == events_before
        finally:
            assert gate.run("exec", "-T", "admin-gateway", "chmod", "600", "/gateway-state/gateway.sqlite3").returncode == 0
        assert spent() == spent_before, "the locked store still consumed an approval"
        wait_gateway_healthy()
        relogin()
        writer = McpSession(http, tokens["write"])
        restore = sign(call(writer, before)["approval_request"])
        assert call(writer, before, approval=restore).get("updated") is True and locale() == before
        print("An unwritable replay store failed the write closed: no update, no spend, and writes resumed once writable.")

        # Clock evidence: with the measure source unreachable and no fresh
        # evidence, writes are disabled and signing is disabled with them. The
        # proof is signed *before* the evidence disappears — the signer reads
        # the same file, and a refused signer would hide the gateway's own
        # denial behind a missing proof.
        relogin()
        writer = McpSession(http, tokens["write"])
        value = "de" if locale() != "de" else "fr"
        prompt = call(writer, value)
        proof = sign(prompt["approval_request"])
        spent_before, events_before = spent(), all_update_events()
        path = overlay("clock-source.yaml", "admin-gateway", KC_MCP_CLOCK_SOURCE_URL="http://127.0.0.1:9/")
        recreate_gateway(path)
        gate.run("exec", "-T", "admin-gateway", "rm", "-f", "/clock/evidence.json")
        time.sleep(8)
        relogin()
        writer = McpSession(http, tokens["write"])
        outcome = call(writer, value, approval=proof)
        assert "clock-sync evidence" in outcome.get("error", ""), f"clock failure surfaced: {outcome}"
        assert spent() == spent_before and all_update_events() == events_before
        refused = op_status("approval-signer", input=json.dumps(prompt["approval_request"]))
        assert refused.returncode != 0 and "signing is disabled" in refused.stderr, \
            "the signer accepted work without fresh clock evidence"
        # Recovery: the healthy gateway measures again, evidence returns, and the
        # signer refuses an impossible skew budget even with fresh evidence.
        recreate_gateway()
        wait_gateway_healthy()
        budget = overlay("clock-budget.yaml", "approval-signer", KC_MCP_CLOCK_SKEW_BUDGET="0.0001")
        os.environ["KC_MCP_COMPOSE_ARGS"] = f"-f {budget}"
        try:
            refused = op_status("approval-signer", input=json.dumps(prompt["approval_request"]))
        finally:
            os.environ["KC_MCP_COMPOSE_ARGS"] = ""
        assert refused.returncode != 0 and "signing is disabled" in refused.stderr, \
            "the signer accepted an impossible clock skew budget"
        relogin()
        writer = McpSession(http, tokens["write"])
        restore = sign(call(writer, before)["approval_request"])
        assert call(writer, before, approval=restore).get("updated") is True and locale() == before
        print("Missing or skewed clock evidence disabled writes and signing; both recovered with the clock.")

        # The limiter is the last phase: it deliberately fills the actor's window.
        # An independent actor's separate window is proven at unit level; here the
        # denial consumes nothing and the window rolls over on its own. Start from
        # an empty window so the fill count is deterministic.
        drain_rate_window()
        relogin()
        writer = McpSession(http, tokens["write"])
        spent_before, events_before = spent(), all_update_events()
        successes, limited = 0, False
        for _ in range(16):
            value = "de" if locale() != "de" else "fr"
            prompt = call(writer, value)
            outcome = call(writer, value, approval=sign(prompt["approval_request"]))
            if "rate limit" in outcome.get("error", ""):
                limited = True
                break
            assert outcome.get("updated") is True, f"unexpected write outcome: {outcome}"
            successes += 1
            assert spent() == spent_before + successes
        assert limited and successes >= 8, f"the limiter never fired after {successes} writes"
        assert spent() == spent_before + successes, "a rate-limited request consumed an approval"
        assert wait_for(all_update_events, events_before + successes) == events_before + successes
        time.sleep(61)
        value = "de" if locale() != "de" else "fr"
        prompt = call(writer, value)
        assert call(writer, value, approval=sign(prompt["approval_request"])).get("updated") is True, \
            "the rate window did not roll over"
        restore = sign(call(writer, before)["approval_request"])
        assert call(writer, before, approval=restore).get("updated") is True and locale() == before
        print(f"The actor's write window filled after {successes} writes and denied the next one without "
              "consuming an approval; the window rolled over on its own.")
        print("Delegated acceptance complete: one durable write per verified approval, across every failure mode.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True)
    parser.add_argument("--port", type=int, default=49448)
    args = parser.parse_args()
    gate = Compose(args.project, args.port)
    with tempfile.TemporaryDirectory(prefix="keycloak-mcp-delegation-") as directory:
        ca = Path(directory) / "demo-ca.pem"
        ca.write_text(gate.invoke("exec", "-T", "edge", "cat", "/trust/edge-ca.pem"))
        os.environ["DEMO_CA_FILE"] = str(ca)
        os.environ["DEMO_PORT"] = str(args.port)
        exercise(gate, directory)


if __name__ == "__main__":
    main()
