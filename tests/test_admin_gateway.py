"""The private Admin gateway's checker answers from a process it does not constrain.

Two things are asserted here.  The first is the decision matrix: the same bearer that is
allowed on one Admin route is denied on every other, and a checker that cannot parse a
request denies rather than allows.  The second is the topology: the route is served by
``mcp/admin_gateway.py`` and not by ``mcp/server.py``, and the sidecar that runs it is
configured without any Workload API credential, so compromising it cannot produce a token
the gateway would accept.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import itertools
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from tests.test_server_gate import HAVE_MCP

LAB = Path(__file__).resolve().parents[1]
sys.path.append(str(LAB / "deploy" / "docker"))

if HAVE_MCP:
    import certifi
    import httpx
    import jwt
    from cryptography.hazmat.primitives.asymmetric import ec

    import admin_gateway
    import bootstrap
    import delegation
    import server
    from auth import KeycloakAuthConfig, TokenClaims
    from delegation import (
        ADMIN_CHECK_PATH,
        ADMIN_CHECK_PORT,
        WORKLOAD_ENV,
        DelegatedAdmin,
        DelegationConfig,
        DelegationError,
    )
    from tool_registry import CLIENTS_READ, LOCALE_FIXTURE_ID, USER_LOCALE, USERS_READ

ISSUER = "https://localhost:49448/realms/lab"
RESOURCE = "https://localhost:49448/mcp"
DESKTOP = "desktop"
ADMIN_BASE = "/admin/realms/lab"
OTHER_USER = "/admin/realms/lab/users/11111111-2222-3333-4444-555555555555"
FIXTURE = f"{ADMIN_BASE}/users/{LOCALE_FIXTURE_ID}"
USERS = f"{ADMIN_BASE}/users"
CLIENTS = f"{ADMIN_BASE}/clients"


def gateway_env(**overrides):
    env = {
        "KC_ISSUER": ISSUER,
        "KC_MCP_RESOURCE_URL": RESOURCE,
        "KC_ALLOWED_CLIENT_IDS": DESKTOP,
        "KC_MCP_INTERACTIVE_CLIENT_IDS": DESKTOP,
        "KC_MCP_DELEGATED_ADMIN_URL": "https://localhost:8801",
        "KC_MCP_DELEGATED_CA_FILE": certifi.where(),
    }
    env.update(overrides)
    return env


@unittest.skipUnless(HAVE_MCP, "the ASGI checker needs the runtime dependencies")
class AdminGatewayDecisionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        env = gateway_env()
        self.config = DelegationConfig.for_gateway(KeycloakAuthConfig.from_env(env), env)
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.calls: list[httpx.Request] = []
        delegate = DelegatedAdmin(self.config, transport=httpx.MockTransport(self._upstream), jwks=self)
        self.addAsyncCleanup(delegate.aclose)
        app = admin_gateway.build_app(delegate)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1")
        self.addAsyncCleanup(self.client.aclose)

    def _upstream(self, request):
        # The checker verifies a signature against the injected JWKS.  A recorded request
        # here would mean it was willing to fetch a token or call the Admin API itself.
        self.calls.append(request)
        return httpx.Response(599)

    async def get_key(self, kid):
        self.assertEqual(kid, "test-key")
        return self.key.public_key()

    def claims(self, capability, *, now=None):
        now = int(time.time()) if now is None else now
        return {
            "iss": ISSUER, "sub": "subject-under-test", "aud": self.config.admin_audience,
            "azp": capability.requester_audience(RESOURCE), "typ": "Bearer",
            "scope": f"kc-admin-api {capability.scope}", "iat": now, "exp": now + 40,
        }

    def token(self, capability, **overrides):
        return jwt.encode(
            {**self.claims(capability), **overrides}, self.key, algorithm="ES256", headers={"kid": "test-key"}
        )

    async def ask(self, *, method="GET", path=USERS, query="max=10&briefRepresentation=true",
                  capability=USERS_READ, bearer=..., headers=None):
        sent = {"x-admin-method": method, "x-admin-path": path, "x-admin-query": query, **(headers or {})}
        if bearer is not None:
            sent["authorization"] = f"Bearer {self.token(capability) if bearer is ... else bearer}"
        response = await self.client.get(ADMIN_CHECK_PATH, headers=sent)
        self.assertEqual(self.calls, [], "the checker must decide without calling out to Keycloak")
        return response

    async def test_permitted_routes_answer_204(self):
        for capability, method, path, query in (
            (USERS_READ, "GET", USERS, "max=10&briefRepresentation=true"),
            (USERS_READ, "GET", FIXTURE, ""),
            (CLIENTS_READ, "GET", CLIENTS, "max=5&search=desk"),
            (CLIENTS_READ, "GET", CLIENTS, "max=2&clientId=desktop"),
            (USER_LOCALE, "PUT", FIXTURE, ""),
        ):
            with self.subTest(capability=capability.scope, method=method, path=path, query=query):
                self.assertEqual((await self.ask(method=method, path=path, query=query, capability=capability)).status_code, 204)

    async def test_a_token_only_answers_for_its_own_route(self):
        for capability, method, path, query in (
            # Wrong route for the capability, including the realm's other Admin collections.
            (USERS_READ, "GET", CLIENTS, "max=5"),
            (CLIENTS_READ, "GET", USERS, "max=5&briefRepresentation=true"),
            (USER_LOCALE, "GET", FIXTURE, ""),
            (USER_LOCALE, "POST", FIXTURE, ""),
            (USER_LOCALE, "PUT", OTHER_USER, ""),
            (USER_LOCALE, "PUT", FIXTURE, "unexpected=1"),
            # Outside the shapes the capability is allowed to touch at all.
            (USERS_READ, "GET", f"{FIXTURE}/consent", ""),
            (USERS_READ, "GET", f"{USERS}/..%2fconsent", ""),
            (USERS_READ, "DELETE", USERS, ""),
            (USERS_READ, "GET", USERS, "max=51&briefRepresentation=true"),
            (USERS_READ, "GET", USERS, "max=0&briefRepresentation=true"),
            (USERS_READ, "GET", USERS, "max=5"),
            (USERS_READ, "GET", USERS, "max=5&max=6&briefRepresentation=true"),
            (USERS_READ, "GET", USERS, "max=5&briefRepresentation=true&realm=master"),
            (CLIENTS_READ, "GET", CLIENTS, "max=5&briefRepresentation=true"),
            (USERS_READ, "GET", "/admin/realms/other/users", "max=5&briefRepresentation=true"),
            (USERS_READ, "GET", "/realms/lab/users", "max=5&briefRepresentation=true"),
            (USERS_READ, "GET", "/admin/realms/lab", ""),
        ):
            with self.subTest(capability=capability.scope, method=method, path=path, query=query):
                self.assertEqual((await self.ask(method=method, path=path, query=query, capability=capability)).status_code, 403)

    async def test_a_bearer_the_checker_cannot_verify_is_denied(self):
        no_audience = jwt.encode(
            {"iss": ISSUER, "exp": int(time.time()) + 60}, self.key, algorithm="ES256", headers={"kid": "test-key"}
        )
        for bearer, label in (
            (None, "no Authorization header"),
            ("", "empty Authorization header"),
            ("Basic dXNlcjpwYXNz", "wrong scheme"),
            ("Bearer", "scheme without a token"),
            ("Bearer not-a-jwt", "malformed token"),
            (no_audience, "token without the required claims"),
        ):
            with self.subTest(label):
                self.assertEqual((await self.ask(bearer=bearer)).status_code, 403)

    async def test_a_token_outside_the_capability_ceiling_is_denied(self):
        expired = int(time.time()) - 5
        for overrides in (
            {"aud": RESOURCE},
            {"aud": [self.config.admin_audience, RESOURCE]},
            {"azp": CLIENTS_READ.requester_audience(RESOURCE)},
            {"typ": "ID"},
            {"scope": f"kc-admin-api {USERS_READ.scope} {CLIENTS_READ.scope}"},
            {"exp": int(time.time()) + 600},
            {"iat": expired - 40, "exp": expired},
            {"sub": ""},
            {"realm_access": {"roles": ["manage-users"]}},
            {"resource_access": {"realm-management": {"roles": ["view-users", "manage-users"]}}},
            {"resource_access": {"account": {"roles": ["view-profile"]}}},
        ):
            with self.subTest(overrides=sorted(overrides)):
                self.assertEqual((await self.ask(bearer=self.token(USERS_READ, **overrides))).status_code, 403)

    async def test_the_inbound_user_token_is_not_a_capability(self):
        # The desktop token the human presented to MCP authorises the tool call, not the
        # Admin request; only the exchanged token passes here.
        inbound = jwt.encode(
            {**self.claims(USERS_READ), "aud": RESOURCE, "azp": DESKTOP, "scope": USERS_READ.scope},
            self.key, algorithm="ES256", headers={"kid": "test-key"},
        )
        self.assertEqual((await self.ask(bearer=inbound)).status_code, 403)

    async def test_the_checker_serves_nothing_but_the_check(self):
        for path in ("/healthz", "/", ADMIN_CHECK_PATH + "/extra"):
            with self.subTest(path=path):
                self.assertNotEqual((await self.client.get(path)).status_code, 204)
        self.assertEqual((await self.client.request("POST", ADMIN_CHECK_PATH)).status_code, 405)

    async def test_the_snapshot_headers_the_gateway_must_set_are_required(self):
        # A request that arrives without the method/path snapshot is not an Admin request
        # the gateway can reason about, so it is denied rather than treated as harmless.
        self.assertEqual((await self.client.get(ADMIN_CHECK_PATH)).status_code, 403)
        self.assertEqual((await self.client.get(ADMIN_CHECK_PATH, headers={"x-admin-method": "GET"})).status_code, 403)


@unittest.skipUnless(HAVE_MCP, "the ASGI checker needs the runtime dependencies")
class CheckerTopologyTests(unittest.TestCase):
    """The check must be structurally separate from the process it constrains."""

    def test_the_mcp_process_does_not_host_the_check(self):
        source = (LAB / "mcp/server.py").read_text()
        self.assertNotIn("delegated_admin_check", source)
        self.assertNotIn("admin_check", source)
        self.assertNotIn("gateway_capability", source)
        self.assertFalse(hasattr(server, "ADMIN_CHECK_PATH"))

    def test_the_sidecar_configuration_refuses_workload_credentials(self):
        for key in WORKLOAD_ENV:
            env = gateway_env(**{key: "/delegate/spire-agent"})
            auth = KeycloakAuthConfig.from_env(env)
            with self.subTest(key=key), self.assertRaises(DelegationError):
                DelegationConfig.for_gateway(auth, env)
        auth = KeycloakAuthConfig.from_env(gateway_env())
        with self.assertRaises(DelegationError):
            DelegationConfig.for_gateway(auth, gateway_env(KC_MCP_DELEGATED_ADMIN_URL=""))

    def test_a_configured_checker_cannot_exchange_even_if_asked(self):
        env = gateway_env()
        config = DelegationConfig.for_gateway(KeycloakAuthConfig.from_env(env), env)
        self.assertFalse(config.can_exchange)
        http_calls: list[httpx.Request] = []

        def refusing_transport(request):
            http_calls.append(request)
            return httpx.Response(599)

        delegate = DelegatedAdmin(config, transport=httpx.MockTransport(refusing_transport), jwks=object())
        self.addCleanup(lambda: asyncio.run(delegate.aclose()))
        svid_calls: list[tuple] = []

        def spy_fetch_svid(*args):
            svid_calls.append(args)
            raise AssertionError("the checker must not reach for a Workload API SVID")

        caller = TokenClaims(
            subject="subject-under-test", client_id=DESKTOP, scopes=frozenset({USERS_READ.scope}), realm="lab",
            expires_at=time.time() + 120, issuer=ISSUER, audience=RESOURCE,
            roles=frozenset({USERS_READ.role}), interactive=True,
        )
        with mock.patch.object(delegation, "fetch_svid", spy_fetch_svid), self.assertRaises(DelegationError) as raised:
            asyncio.run(delegate.exchange(USERS_READ, caller, "inbound-token"))
        # The rejection must happen before any side effect: no token-endpoint HTTP and no
        # SVID retrieval, so the error itself is the only observable behaviour.
        self.assertIn("Workload API", str(raised.exception))
        self.assertEqual(http_calls, [])
        self.assertEqual(svid_calls, [])

    def test_nginx_points_at_the_injected_sidecar_port(self):
        listener = bootstrap.admin_listener()
        self.assertIn(f"proxy_pass http://127.0.0.1:{ADMIN_CHECK_PORT}{ADMIN_CHECK_PATH};", listener)
        self.assertNotIn("127.0.0.1:8800/__delegated_admin_check", listener)
        self.assertNotIn("@ADMIN_CHECK_PORT@", listener)
        # The trusted edge namespace keeps its loopback listener; the network face is
        # bound through the Compose alias that names only the application interface,
        # never a wildcard that would also reach the frontend or identity networks.
        self.assertIn("listen 127.0.0.1:8801 ssl;", listener)
        self.assertIn(f"listen {bootstrap.EDGE_ADMIN_ALIAS}:8801 ssl;", listener)
        self.assertNotIn("listen 8801 ssl;", listener)
        self.assertNotIn("@", listener)

    def test_the_edge_reaches_mcp_only_through_the_relay_backend(self):
        base = "https://localhost:49443"
        backend = bootstrap.mcp_relay_backend(base)
        edge = bootstrap.render_edge_config(base, backend=backend, private_admin=True).decode()
        self.assertIn(f"set $mcp_backend {backend};", edge)
        self.assertIn("proxy_pass http://$mcp_backend$uri$is_args$args;", edge)
        self.assertIn(f"listen {bootstrap.EDGE_ADMIN_ALIAS}:8801 ssl;", edge)
        self.assertNotIn("listen 8801 ssl;", edge)
        self.assertNotIn("@", edge)
        # Without the delegated profile there is no private listener and MCP still
        # shares the edge namespace, so the loopback backend stays.
        plain = bootstrap.render_edge_config(
            "https://localhost:49443", backend=bootstrap.MCP_LOOPBACK_BACKEND, private_admin=False,
        ).decode()
        self.assertIn(f"set $mcp_backend {bootstrap.MCP_LOOPBACK_BACKEND};", plain)
        self.assertNotIn("8801", plain)

    def test_the_relay_is_fixed_target_in_the_mcp_namespace(self):
        relay = bootstrap.render_relay_config("https://localhost:49443").decode()
        # Forward legs: only the two edge listeners, reached through the pinned name.
        self.assertIn(f"default {bootstrap.EDGE_SERVICE_NAME};", relay)
        self.assertIn("listen 127.0.0.1:49443;", relay)
        self.assertIn("proxy_pass $edge_upstream:49443;", relay)
        self.assertIn("listen 127.0.0.1:8801;", relay)
        self.assertIn("proxy_pass $edge_upstream:8801;", relay)
        # Reverse leg: the edge reaches MCP's loopback server, nothing else can.
        self.assertIn(f"listen {bootstrap.RELAY_REVERSE_PORT};", relay)
        self.assertIn("proxy_pass 127.0.0.1:8800;", relay)
        self.assertNotIn("@", relay)
        self.assertNotIn(str(ADMIN_CHECK_PORT), relay)
        self.assertNotIn("keycloak", relay)

    def test_compose_isolates_the_application_network_without_pinned_addresses(self):
        compose = (LAB / "deploy/docker/compose.delegated.yaml").read_text()
        self.assertIn(f"network_mode: service:{bootstrap.RELAY_SERVICE_NAME}", compose)
        # The edge's Admin face is the alias bootstrap binds the listener to, and it
        # exists only on the internal application network the relay also joins.
        self.assertIn(f"aliases: [{bootstrap.EDGE_ADMIN_ALIAS}]", compose)
        self.assertIn("application:", compose)
        self.assertIn("networks: [application]", compose)
        self.assertIn("internal: true", compose)
        # Auto-assigned subnets: a fixed pool can collide with the host's docker
        # address space, and the boundary holds on network membership, not addresses.
        self.assertNotIn("ipv4_address", compose)
        self.assertNotIn("subnet:", compose)
        # The relay gets its own config volume: it must not read the edge's TLS key.
        self.assertIn("relay-config:/tls:ro", compose)
        self.assertIn("- relay-config:/install/relay", compose)

    def test_edge_config_migration_replaces_only_derived_files_idempotently(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for part in ("edge", "relay", "state"):
                (root / part).mkdir()
            (root / "edge" / "edge.crt").write_bytes(b"installed trust material must survive")
            (root / "edge" / "nginx.conf").write_text("listen 127.0.0.1:8801 ssl; # revision 1\n")
            revision = root / "state" / "edge-config-revision"
            with mock.patch.object(bootstrap, "ROOT", root), mock.patch.object(bootstrap.os, "chown"), mock.patch.object(bootstrap.os, "fchown"):
                with contextlib.redirect_stdout(io.StringIO()) as first:
                    bootstrap.migrate_edge_config("https://localhost:49443", root / "state")
                self.assertIn("Migrated delegated edge configuration from revision 1", first.getvalue())
                self.assertEqual(revision.read_text().strip(), str(bootstrap.EDGE_CONFIG_REVISION))
                migrated = (root / "edge" / "nginx.conf").read_text()
                self.assertIn(f"listen {bootstrap.EDGE_ADMIN_ALIAS}:8801 ssl;", migrated)
                self.assertIn(f"set $mcp_backend {bootstrap.mcp_relay_backend('https://localhost:49443')};", migrated)
                self.assertIn("proxy_pass $edge_upstream:8801;", (root / "relay" / "nginx.conf").read_text())
                self.assertEqual((root / "edge" / "edge.crt").read_bytes(), b"installed trust material must survive")
                sentinel = migrated + "# unchanged by a repeat\n"
                (root / "edge" / "nginx.conf").chmod(0o600)
                (root / "edge" / "nginx.conf").write_text(sentinel)
                with contextlib.redirect_stdout(io.StringIO()) as second:
                    bootstrap.migrate_edge_config("https://localhost:49443", root / "state")
                self.assertEqual(second.getvalue(), "")
                self.assertEqual((root / "edge" / "nginx.conf").read_text(), sentinel)
                revision.chmod(0o600)
                revision.write_text("7\n")
                with self.assertRaises(RuntimeError):
                    bootstrap.migrate_edge_config("https://localhost:49443", root / "state")
                revision.write_text("junk\n")
                with self.assertRaises(RuntimeError):
                    bootstrap.migrate_edge_config("https://localhost:49443", root / "state")

    def test_install_seeds_markers_only_in_volumes_without_image_mount_points(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for part in (*bootstrap.LAYOUT, "relay", "approval-operator", "delegate", "approval-state", "desktop-fixtures", "state"):
                (root / part).mkdir()
            environment = {"DEMO_PROFILE": "delegated", "DEMO_PORT": "49443"}
            specs = {
                **{name: spec[3] for name, spec in bootstrap.LAYOUT.items()},
                "relay": bootstrap.RELAY_LAYOUT[3],
                "approval-operator": ("signer.key",),
                "delegate": ("approval.pub", "spire-agent"),
                "approval-state": (),
                "desktop-fixtures": ("passwords.json",),
            }
            fake_files = {name: dict.fromkeys(filenames, b"seed") for name, filenames in specs.items()}
            with mock.patch.object(bootstrap, "ROOT", root), mock.patch.object(bootstrap.os, "chown"), \
                    mock.patch.object(bootstrap.os, "fchown"), \
                    mock.patch.object(bootstrap, "generated_files", lambda base, **kw: fake_files), \
                    mock.patch.dict(os.environ, environment), contextlib.redirect_stdout(io.StringIO()):
                bootstrap.install("https://localhost:49443")
            for part in ("workload", "approval-state"):
                self.assertTrue((root / part / ".initialized").is_file(), part)
            # Data directories must stay pristine: initdb and SPIRE refuse a non-empty store.
            for part in ("postgres", "spire-data", "agent-data"):
                self.assertEqual(list((root / part).iterdir()), [], part)

    def test_upgrade_of_an_8803_install_keeps_the_public_origin(self):
        # The pre-isolation bootstrap accepted demo port 8803. An upgrade in place
        # must keep that origin (issuer, resource, certificate hostname) and move
        # only the internal relay reverse leg to the alternate port.
        self.assertEqual(bootstrap.relay_reverse_port("https://localhost:49443"), bootstrap.RELAY_REVERSE_PORT)
        self.assertEqual(bootstrap.relay_reverse_port("https://localhost:8803"), bootstrap.RELAY_REVERSE_PORT_ALT)
        base = "https://localhost:8803"
        relay = bootstrap.render_relay_config(base).decode()
        self.assertIn("listen 127.0.0.1:8803;", relay)
        self.assertIn(f"listen {bootstrap.RELAY_REVERSE_PORT_ALT};", relay)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for part in ("edge", "relay", "state"):
                (root / part).mkdir()
            (root / "edge" / "nginx.conf").write_text("listen 127.0.0.1:8803 ssl; # revision 1\n")
            with mock.patch.object(bootstrap, "ROOT", root), mock.patch.object(bootstrap.os, "chown"), \
                    mock.patch.object(bootstrap.os, "fchown"), contextlib.redirect_stdout(io.StringIO()) as migrated:
                bootstrap.migrate_edge_config(base, root / "state")
            self.assertIn("revision 1 to", migrated.getvalue())
            edge = (root / "edge" / "nginx.conf").read_text()
            self.assertIn("listen 8803 ssl;", edge)
            self.assertIn(f"set $mcp_backend {bootstrap.RELAY_SERVICE_NAME}:{bootstrap.RELAY_REVERSE_PORT_ALT};", edge)
            # Both configs render from the same selection.
            self.assertIn(f"listen {bootstrap.RELAY_REVERSE_PORT_ALT};", (root / "relay" / "nginx.conf").read_text())
        with mock.patch.dict(os.environ, {"DEMO_PROFILE": "delegated", "DEMO_PORT": "8803"}):
            self.assertEqual(bootstrap.origin(), base)
        with mock.patch.dict(os.environ, {"DEMO_PROFILE": "delegated", "DEMO_PORT": "8804"}):
            self.assertEqual(bootstrap.origin(), "https://localhost:8804")
        for taken in ("8801", "8802"):
            with mock.patch.dict(os.environ, {"DEMO_PROFILE": "delegated", "DEMO_PORT": taken}), self.assertRaises(ValueError):
                bootstrap.origin()

    def test_volume_marker_rejects_planted_links_and_preserves_volume_data(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for part in (*bootstrap.LAYOUT, "relay", "approval-operator", "delegate", "approval-state", "desktop-fixtures", "state"):
                (root / part).mkdir()
            environment = {"DEMO_PROFILE": "delegated", "DEMO_PORT": "49443"}
            specs = {
                **{name: spec[3] for name, spec in bootstrap.LAYOUT.items()},
                "relay": bootstrap.RELAY_LAYOUT[3],
                "approval-operator": ("signer.key",),
                "delegate": ("approval.pub", "spire-agent"),
                "approval-state": (),
                "desktop-fixtures": ("passwords.json",),
            }
            fake_files = {name: dict.fromkeys(filenames, b"seed") for name, filenames in specs.items()}
            with mock.patch.object(bootstrap, "ROOT", root), mock.patch.object(bootstrap.os, "chown"), \
                    mock.patch.object(bootstrap.os, "fchown"), \
                    mock.patch.object(bootstrap, "generated_files", lambda base, **kw: fake_files), \
                    mock.patch.dict(os.environ, environment), contextlib.redirect_stdout(io.StringIO()):
                bootstrap.install("https://localhost:49443")
            replay = root / "approval-state" / "used.sqlite3"
            replay.write_bytes(b"approval replay state")
            replay.chmod(0o600)
            # A marker replaced by a symlink out of the volume must never be written
            # through: exclusive no-follow creation sees the link and leaves it alone.
            planted = root / "approval-state" / ".initialized"
            outside = root / "outside-target"
            planted.unlink()
            planted.symlink_to(outside)
            for _ in range(2):
                with mock.patch.object(bootstrap, "ROOT", root), mock.patch.object(bootstrap.os, "chown"), \
                        mock.patch.object(bootstrap.os, "fchown"), \
                        mock.patch.object(bootstrap, "generated_files", lambda base, **kw: fake_files), \
                        mock.patch.dict(os.environ, environment), contextlib.redirect_stdout(io.StringIO()):
                    bootstrap.install("https://localhost:49443")
            self.assertFalse(outside.exists(), "bootstrap wrote through a planted symlink")
            self.assertTrue(planted.is_symlink())
            self.assertEqual(replay.read_bytes(), b"approval replay state")
            self.assertEqual(replay.stat().st_mode & 0o777, 0o600)

    def test_the_sidecar_container_mounts_no_workload_identity(self):
        lines = (LAB / "deploy/docker/compose.delegated.yaml").read_text().splitlines()
        start = lines.index("  admin-gateway:")
        block = "\n".join(itertools.takewhile(lambda line: line.startswith("    "), lines[start + 1:]))
        self.assertIn("image: ${COMPOSE_PROJECT_NAME}-mcp", block)
        self.assertIn(f"http://127.0.0.1:{ADMIN_CHECK_PORT}{ADMIN_CHECK_PATH}", block)
        # The port comes from the constant the nginx listener is built from, so the
        # compose file must not offer a second, drift-prone way to set it.
        self.assertNotIn("KC_MCP_ADMIN_CHECK_PORT", block)
        self.assertIn("edge-trust:/trust:ro", block)
        self.assertIn("entrypoint: [python, /app/mcp/admin_gateway.py]", block)
        self.assertNotIn("workload-socket", block)
        self.assertNotIn("delegate:", block)
        self.assertNotIn("pid:", block)


if __name__ == "__main__":
    unittest.main()
