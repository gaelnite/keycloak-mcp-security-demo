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
import hashlib
import io
import itertools
import json
import os
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from email.utils import format_datetime
from pathlib import Path
from unittest import mock

from tests.test_server_gate import HAVE_MCP

LAB = Path(__file__).resolve().parents[1]
sys.path.append(str(LAB / "deploy" / "docker"))

if HAVE_MCP:
    import sqlite3

    import certifi
    import httpx
    import jwt
    import sign_approval
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    import admin_gateway
    import bootstrap
    import delegation
    import server
    from approval import ApprovalVerifier
    from auth import KeycloakAuthConfig, TokenClaims
    from clock_evidence import ClockEvidence, write_evidence
    from delegation import (
        ADMIN_CHECK_PATH,
        ADMIN_CHECK_PORT,
        ADMIN_WRITE_PATH,
        ATTEMPT_HEADER,
        GATEWAY_PROTOCOL_VERSION,
        PROTOCOL_HEADER,
        WORKLOAD_ENV,
        DelegatedAdmin,
        DelegatedIdentity,
        DelegationConfig,
        DelegationError,
    )
    from gateway_store import GatewayStore, StoreError
    from identities import oidc_entity_id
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
        ):
            with self.subTest(capability=capability.scope, method=method, path=path, query=query):
                self.assertEqual((await self.ask(method=method, path=path, query=query, capability=capability)).status_code, 204)

    async def test_the_former_write_route_is_denied_for_every_bearer(self):
        # The PUT user-locale rule is gone: the approved write rides the separate
        # envelope contract, and no Admin-route bearer — including the locale
        # writer's own — may PUT anything any more.
        for capability in (USER_LOCALE, USERS_READ, CLIENTS_READ):
            for method, path in (("PUT", FIXTURE), ("PUT", OTHER_USER), ("POST", FIXTURE), ("DELETE", USERS)):
                with self.subTest(capability=capability.scope, method=method, path=path):
                    self.assertEqual((await self.ask(method=method, path=path, query="", capability=capability)).status_code, 403)

    async def test_an_implicit_head_on_a_get_route_is_denied(self):
        # HEAD reaches the same nginx location as GET, but the checker only ever
        # enumerates GET, so an implicit HEAD is a denial, never a silent permit.
        for capability, path, query in (
            (USERS_READ, USERS, "max=10&briefRepresentation=true"),
            (USERS_READ, FIXTURE, ""),
            (CLIENTS_READ, CLIENTS, "max=5"),
        ):
            with self.subTest(capability=capability.scope, path=path):
                self.assertEqual((await self.ask(method="HEAD", path=path, query=query, capability=capability)).status_code, 403)

    async def test_a_token_only_answers_for_its_own_route(self):
        for capability, method, path, query in (
            # Wrong route for the capability, including the realm's other Admin collections.
            (USERS_READ, "GET", CLIENTS, "max=5"),
            (CLIENTS_READ, "GET", USERS, "max=5&briefRepresentation=true"),
            (USER_LOCALE, "GET", FIXTURE, ""),
            (USER_LOCALE, "POST", FIXTURE, ""),
            (USER_LOCALE, "PUT", OTHER_USER, ""),
            (USER_LOCALE, "PUT", FIXTURE, "unexpected=1"),
            # The write envelope is not an Admin route the checker can ever permit.
            (USER_LOCALE, "POST", "/__approved_locale_write", ""),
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
@unittest.skipUnless(HAVE_MCP, "the write handler needs the runtime dependencies")
class ApprovedWriteHandlerTests(unittest.IsolatedAsyncioTestCase):
    """The gateway's write contract: one envelope, one proof, one durable attempt.

    Everything here runs the real handler over a real Unix socket with an
    injected upstream transport.  The deterministic crash faults (committed but
    never sent, applied but never answered) exit the process by design and are
    exercised end to end by the Docker acceptance instead.
    """

    SUBJECT = "subject-under-test"
    OTHER_SUBJECT = "second-actor"

    def setUp(self) -> None:
        env = gateway_env()
        self.config = DelegationConfig.for_gateway(KeycloakAuthConfig.from_env(env), env)
        self.bearer_key = ec.generate_private_key(ec.SECP256R1())
        self.approval_key = Ed25519PrivateKey.generate()
        self.verifier = ApprovalVerifier(
            self.approval_key.public_key(), issuer="keycloak-mcp-approval", audience=RESOURCE, max_ttl=90
        )
        self.actor = oidc_entity_id(ISSUER, self.SUBJECT)
        self.other_actor = oidc_entity_id(ISSUER, self.OTHER_SUBJECT)
        self.upstream_calls: list[httpx.Request] = []
        self.profile_reads: list[httpx.Request] = []
        self.upstream_status = 204
        self.upstream_error: Exception | None = None
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.store = GatewayStore(str(self.root / "gateway.sqlite3"))
        self.clock_gate = admin_gateway.ClockGate(
            "https://clock.example.test/",
            str(self.root / "evidence.json"),
            max_age=120.0,
            skew_budget=2.0,
            transport=httpx.MockTransport(self._unreachable),
        )
        write_evidence(self.clock_gate.evidence_path, ClockEvidence("https://clock.example.test/", time.time(), 0.0))
        delegate = DelegatedAdmin(self.config, transport=httpx.MockTransport(self._refuse), jwks=self)
        self.addAsyncCleanup(delegate.aclose)
        self.handler = self.build_handler(delegate)
        self.socket_path = str(self.root / "write.sock")
        self.server: asyncio.Server | None = None
        self._served = None
        self.addAsyncCleanup(self._close_server)

    def build_handler(self, delegate, *, store=None, upstream=None) -> admin_gateway.ApprovedWriteHandler:
        handler = admin_gateway.ApprovedWriteHandler(
            delegate=delegate,
            verifier=self.verifier,
            store=store or self.store,
            clock_gate=self.clock_gate,
            upstream_origin="http://keycloak:8080",
            upstream_transport=httpx.MockTransport(upstream or self._upstream),
        )
        self.addAsyncCleanup(handler.aclose)
        return handler

    def test_the_factory_builds_from_the_environment_without_test_overrides(self):
        # The production entry point calls the factory with the environment alone.
        # The override lookups must not assume the test harness always supplies
        # them: a bare pop once raised KeyError before the gateway ever served.
        env = gateway_env(
            **{
                admin_gateway.APPROVAL_KEY_ENV: str(self.root / "factory-approval.pub"),
                admin_gateway.APPROVAL_AUDIENCE_ENV: RESOURCE,
                admin_gateway.STATE_DB_ENV: str(self.root / "factory-gateway.sqlite3"),
                admin_gateway.CLOCK_EVIDENCE_ENV: str(self.root / "factory-evidence.json"),
            }
        )
        key = self.approval_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        (self.root / "factory-approval.pub").write_bytes(key)
        database = self.root / "factory-gateway.sqlite3"
        store = GatewayStore(str(database))
        fingerprint = hashlib.sha256(key).hexdigest()
        store.meta_set("key_fingerprint", fingerprint)
        store.meta_set("gateway_config_revision", str(admin_gateway.GATEWAY_CONFIG_REVISION))
        (self.root / admin_gateway.STORE_BINDING_FILE).write_text(store.store_id() + "\n")
        delegate = DelegatedAdmin(self.config, transport=httpx.MockTransport(self._refuse), jwks=self)
        self.addAsyncCleanup(delegate.aclose)
        handler = admin_gateway.write_handler_factory(delegate, env)
        self.addAsyncCleanup(handler.aclose)
        self.assertIsNotNone(handler)
        self.assertTrue(handler.store_is_current())
        # Without a CA file the measurement uses the default trust store; with one
        # the factory wires the demo PKI into the clock transport.
        self.assertIsNone(handler.clock_gate.transport)
        ca_env = gateway_env(**{
            admin_gateway.APPROVAL_KEY_ENV: str(self.root / "factory-approval.pub"),
            admin_gateway.APPROVAL_AUDIENCE_ENV: RESOURCE,
            admin_gateway.STATE_DB_ENV: str(database),
            admin_gateway.CLOCK_EVIDENCE_ENV: str(self.root / "factory-ca-evidence.json"),
            admin_gateway.CLOCK_CA_ENV: certifi.where(),
        })
        ca_delegate = DelegatedAdmin(self.config, transport=httpx.MockTransport(self._refuse), jwks=self)
        self.addAsyncCleanup(ca_delegate.aclose)
        ca_handler = admin_gateway.write_handler_factory(ca_delegate, ca_env)
        self.addAsyncCleanup(ca_handler.aclose)
        self.assertIsNotNone(ca_handler.clock_gate.transport)
        database.unlink()
        with self.assertRaises(StoreError):
            admin_gateway.write_handler_factory(delegate, env)
        self.assertFalse(database.exists(), "opening missing replay state must not create an empty replacement")
        replacement = GatewayStore(str(database))
        replacement.meta_set("key_fingerprint", fingerprint)
        replacement.meta_set("gateway_config_revision", str(admin_gateway.GATEWAY_CONFIG_REVISION))
        with self.assertRaisesRegex(StoreError, "does not match the installation"):
            admin_gateway.write_handler_factory(delegate, env)

    async def get_key(self, kid):
        self.assertEqual(kid, "test-key")
        return self.bearer_key.public_key()

    def _refuse(self, request):
        raise AssertionError("the checker side must not call out during a write")

    def _unreachable(self, request):
        raise httpx.ConnectError("the time source is unreachable")

    def _upstream(self, request):
        if request.method == "GET":
            self.profile_reads.append(request)
            return httpx.Response(200, json={
                "id": LOCALE_FIXTURE_ID,
                "username": "demo-locale-target",
                "firstName": "Locale",
                "lastName": "Fixture",
                "email": "fixture@example.invalid",
                "enabled": False,
                "attributes": {"locale": ["en"], "test": ["one", "two"]},
                "requiredActions": ["VERIFY_EMAIL"],
            })
        self.upstream_calls.append(request)
        if self.upstream_error is not None:
            raise self.upstream_error
        return httpx.Response(self.upstream_status)

    # -- request builders ----------------------------------------------------
    def bearer(self, capability=USER_LOCALE, *, subject=None, **overrides):
        now = int(time.time())
        claims = {
            "iss": ISSUER, "sub": subject or self.SUBJECT, "aud": self.config.admin_audience,
            "azp": capability.requester_audience(RESOURCE), "typ": "Bearer",
            "scope": f"kc-admin-api {capability.scope}", "iat": now, "exp": now + 40, **overrides,
        }
        return jwt.encode(claims, self.bearer_key, algorithm="ES256", headers={"kid": "test-key"})

    def proof(self, *, jti="jti-1", locale="de", subject=None, realm="lab", key=None, **overrides):
        now = int(time.time())
        claims = {
            "iss": "keycloak-mcp-approval", "aud": RESOURCE, "sub": subject or self.actor,
            "jti": jti, "iat": now, "exp": now + 60,
            "tool": "set_user_locale", "action": "write", "target": LOCALE_FIXTURE_ID,
            "realm": realm, "locale": locale, **overrides,
        }
        return jwt.encode(claims, key or self.approval_key, algorithm="EdDSA")

    def raw(self, *, method="POST", target=ADMIN_WRITE_PATH, version="HTTP/1.1", headers=None, body=b""):
        if headers is None:
            headers = [
                ("Host", "localhost:8801"),
                ("Authorization", f"Bearer {self.bearer()}"),
                ("X-Operator-Approval", self.proof()),
                ("X-Approved-Locale", "de"),
                ("Content-Length", str(len(body))),
            ]
        lines = [f"{method} {target} {version}"] + [f"{name}: {value}" for name, value in headers]
        return ("\r\n".join(lines) + "\r\n\r\n").encode() + body

    async def send(self, payload: bytes) -> tuple[int, dict[str, str], bytes]:
        if self.server is None or self._served is not self.handler:
            if self.server is not None:
                self.server.close()
                await self.server.wait_closed()
                with contextlib.suppress(OSError):
                    os.unlink(self.socket_path)
            self.server = await asyncio.start_unix_server(self.handler.handle, path=self.socket_path)
            self._served = self.handler
        reader, writer = await asyncio.open_unix_connection(self.socket_path)
        try:
            writer.write(payload)
            await writer.drain()
            data = await reader.read()
        finally:
            writer.close()
        head, _, body = data.partition(b"\r\n\r\n")
        status_line, _, header_block = head.partition(b"\r\n")
        status = int(status_line.split(b" ")[1])
        received = {}
        for line in header_block.split(b"\r\n"):
            name, _, value = line.partition(b": ")
            received[name.decode().lower()] = value.decode()
        return status, received, body

    async def _close_server(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
        with contextlib.suppress(OSError):
            os.unlink(self.socket_path)

    def used_rows(self) -> list[tuple]:
        with contextlib.closing(sqlite3.connect(self.store.path)) as connection:
            return connection.execute("SELECT jti, expires FROM used ORDER BY jti").fetchall()

    # -- the happy path ---------------------------------------------------------
    async def test_valid_envelope_writes_once_and_records_applied(self):
        bearer = self.bearer()
        status, headers, body = await self.send(self.raw(headers=[
            ("Host", "localhost:8801"),
            ("Authorization", f"Bearer {bearer}"),
            ("X-Operator-Approval", self.proof()),
            ("X-Approved-Locale", "de"),
            ("Content-Length", "0"),
        ]))
        self.assertEqual(status, 200)
        self.assertEqual(headers[PROTOCOL_HEADER], str(GATEWAY_PROTOCOL_VERSION))
        self.assertTrue(headers[ATTEMPT_HEADER])
        self.assertEqual(json.loads(body), {"updated": True})
        self.assertEqual(len(self.profile_reads), 1)
        self.assertEqual(len(self.upstream_calls), 1)
        request = self.upstream_calls[0]
        self.assertEqual(request.method, "PUT")
        self.assertEqual(str(request.url), f"http://keycloak:8080{ADMIN_BASE}/users/{LOCALE_FIXTURE_ID}")
        self.assertEqual(self.profile_reads[0].url, request.url)
        self.assertEqual(self.profile_reads[0].headers["authorization"], f"Bearer {bearer}")
        self.assertEqual(json.loads(request.content), {
            "username": "demo-locale-target",
            "firstName": "Locale",
            "lastName": "Fixture",
            "email": "fixture@example.invalid",
            "attributes": {"locale": ["de"], "test": ["one", "two"]},
        })
        self.assertEqual(request.headers["authorization"], f"Bearer {bearer}")
        self.assertNotIn("x-operator-approval", request.headers)
        self.assertEqual([row[0] for row in self.used_rows()], ["jti-1"])
        attempt = self.store.attempt(headers[ATTEMPT_HEADER])
        self.assertEqual(attempt.outcome, "applied")
        self.assertEqual(attempt.actor, self.actor)
        self.assertEqual(attempt.locale, "de")

    # -- the strict parser -------------------------------------------------------
    async def test_methods_targets_and_versions_outside_the_contract_are_rejected(self):
        for method in ("GET", "PUT", "HEAD", "DELETE", "POST ", "post"):
            with self.subTest(method=repr(method)):
                status, _, _ = await self.send(self.raw(method=method, target=ADMIN_WRITE_PATH, version="HTTP/1.1"))
                self.assertEqual(status, 400)
        for target in (
            ADMIN_WRITE_PATH + "/", ADMIN_WRITE_PATH + "//", ADMIN_WRITE_PATH + "?x=1", ADMIN_WRITE_PATH + "?",
            ADMIN_WRITE_PATH + "#frag", FIXTURE, "/admin/realms/lab/users", "", "//", "/%2F__approved_locale_write",
        ):
            with self.subTest(target=repr(target)):
                status, _, _ = await self.send(self.raw(target=target))
                self.assertEqual(status, 400)
        for version in ("HTTP/1.0", "HTTP/2", "http/1.1"):
            with self.subTest(version=version):
                status, _, _ = await self.send(self.raw(version=version))
                self.assertEqual(status, 400)
        self.assertEqual(self.upstream_calls, [])
        self.assertEqual(self.used_rows(), [])

    async def test_missing_duplicate_and_malformed_headers_are_rejected(self):
        base = [
            ("Host", "localhost:8801"),
            ("Authorization", f"Bearer {self.bearer()}"),
            ("X-Operator-Approval", self.proof()),
            ("X-Approved-Locale", "de"),
            ("Content-Length", "0"),
        ]
        cases = {
            "no authorization": [h for h in base if h[0] != "Authorization"],
            "no proof": [h for h in base if h[0] != "X-Operator-Approval"],
            "no locale": [h for h in base if h[0] != "X-Approved-Locale"],
            "duplicate locale identical": base + [("X-Approved-Locale", "de")],
            "duplicate locale differing": base + [("X-Approved-Locale", "fr")],
            "duplicate authorization": base + [("Authorization", f"Bearer {self.bearer()}")],
            "duplicate proof": base + [("X-Operator-Approval", self.proof())],
            "unsupported header": base + [("X-Forwarded-For", "1.2.3.4")],
            "oversized proof": [(n, "x" * 2100 if n == "X-Operator-Approval" else v) for n, v in base],
            "header without colon": [("Host", "localhost:8801"), ("Broken",), *base[2:]],
        }
        for label, headers in cases.items():
            with self.subTest(label=label):
                lines = [f"POST {ADMIN_WRITE_PATH} HTTP/1.1"]
                for header in headers:
                    lines.append(f"{header[0]}: {header[1]}" if len(header) > 1 else header[0])
                payload = ("\r\n".join(lines) + "\r\n\r\n").encode()
                status, _, _ = await self.send(payload)
                self.assertEqual(status, 400)
        # An obs-fold continuation line is a framing violation, not a folded value.
        folded = (
            f"POST {ADMIN_WRITE_PATH} HTTP/1.1\r\n"
            "Host: localhost:8801\r\n"
            f"Authorization: Bearer {self.bearer()}\r\n"
            "X-Operator-Approval: folded\r\n continuation\r\n"
            "X-Approved-Locale: de\r\n"
            "Content-Length: 0\r\n\r\n"
        ).encode()
        status, _, _ = await self.send(folded)
        self.assertEqual(status, 400)
        # A nonempty body is read and refused, never silently discarded.
        status, _, _ = await self.send(self.raw(body=b'{"locale": "fr"}', headers=[
            ("Host", "localhost:8801"),
            ("Authorization", f"Bearer {self.bearer()}"),
            ("X-Operator-Approval", self.proof()),
            ("X-Approved-Locale", "de"),
            ("Content-Length", "16"),
        ]))
        self.assertEqual(status, 400)
        status, _, _ = await self.send(self.raw(body=b" \t\r\n"))
        self.assertEqual(status, 400)
        # Garbage on the wire denies rather than confuses.
        for garbage in (b"\r\n\r\n", b"not http at all\r\n\r\n", b"POST /__approved_locale_write HTTP/1.1\r\nX: \r\n\r\n"):
            with self.subTest(garbage=garbage[:20]):
                status, _, _ = await self.send(garbage)
                self.assertEqual(status, 400)
        self.assertEqual(self.upstream_calls, [])
        self.assertEqual(self.used_rows(), [])

    # -- bearer and proof bindings ------------------------------------------------
    async def test_wrong_bearer_capability_or_actor_is_denied_without_consuming(self):
        cases = {
            "read capability bearer": self.raw(headers=[
                ("Host", "localhost:8801"),
                ("Authorization", f"Bearer {self.bearer(USERS_READ)}"),
                ("X-Operator-Approval", self.proof()),
                ("X-Approved-Locale", "de"),
                ("Content-Length", "0"),
            ]),
            "garbage bearer": self.raw(headers=[
                ("Host", "localhost:8801"),
                ("Authorization", "Bearer not-a-jwt"),
                ("X-Operator-Approval", self.proof()),
                ("X-Approved-Locale", "de"),
                ("Content-Length", "0"),
            ]),
            "inbound user token": self.raw(headers=[
                ("Host", "localhost:8801"),
                ("Authorization", f"Bearer {jwt.encode({'iss': ISSUER, 'exp': int(time.time()) + 60}, self.bearer_key, algorithm='ES256', headers={'kid': 'test-key'})}"),
                ("X-Operator-Approval", self.proof()),
                ("X-Approved-Locale", "de"),
                ("Content-Length", "0"),
            ]),
        }
        for label, payload in cases.items():
            with self.subTest(label=label):
                status, _, _ = await self.send(payload)
                self.assertEqual(status, 403)
        self.assertEqual(self.upstream_calls, [])
        self.assertEqual(self.used_rows(), [])

    async def test_invalid_mismatched_and_expired_proofs_are_denied(self):
        other_key = Ed25519PrivateKey.generate()
        cases = {
            "foreign signature": self.proof(key=other_key),
            "wrong actor": self.proof(subject="oidc:" + "0" * 64),
            "wrong realm": self.proof(realm="other"),
            "locale claim disagrees with header": self.proof(locale="fr"),
            "expired": self.proof(iat=int(time.time()) - 200, exp=int(time.time()) - 100),
            "wrong target": self.proof(target="11111111-2222-3333-4444-555555555555"),
            "wildcard target": self.proof(target="*"),
            "wrong tool": self.proof(tool="config_cli_apply"),
        }
        for label, token in cases.items():
            with self.subTest(label=label):
                status, _, _ = await self.send(self.raw(headers=[
                    ("Host", "localhost:8801"),
                    ("Authorization", f"Bearer {self.bearer()}"),
                    ("X-Operator-Approval", token),
                    ("X-Approved-Locale", "de"),
                    ("Content-Length", "0"),
                ]))
                self.assertEqual(status, 403)
        # An unsupported locale is a contract violation, refused before any proof work.
        status, _, _ = await self.send(self.raw(headers=[
            ("Host", "localhost:8801"),
            ("Authorization", f"Bearer {self.bearer()}"),
            ("X-Operator-Approval", self.proof()),
            ("X-Approved-Locale", "es"),
            ("Content-Length", "0"),
        ]))
        self.assertEqual(status, 400)
        self.assertEqual(self.upstream_calls, [])
        self.assertEqual(self.used_rows(), [])

    # -- replay, atomicity and reconciliation ------------------------------------
    async def test_replay_is_denied_and_survives_a_restart_while_valid(self):
        first = await self.send(self.raw())
        self.assertEqual(first[0], 200)
        replay = await self.send(self.raw())
        self.assertEqual(replay[0], 409)
        self.assertEqual(json.loads(replay[2]), {"error": "approval_replayed"})
        self.assertEqual(len(self.upstream_calls), 1)
        # A fresh store object over the same file: the spent id is still spent.
        restarted = GatewayStore(self.store.path)
        handler = self.build_handler(self.handler.delegate, store=restarted)
        self.handler = handler
        again = await self.send(self.raw())
        self.assertEqual(again[0], 409)
        self.assertEqual(len(self.upstream_calls), 1)

    async def test_competing_reserves_have_a_single_winner(self):
        stores = [GatewayStore(self.store.path) for _ in range(2)]
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(
                lambda store: store.reserve(
                    jti="race", expires_at=time.time() + 60, actor=self.actor,
                    target=LOCALE_FIXTURE_ID, locale="de", fixture=LOCALE_FIXTURE_ID,
                ).status,
                stores,
            ))
        self.assertEqual(sorted(results), ["replayed", "reserved"])

    async def test_unresolved_attempt_blocks_fresh_approvals_until_reconciled(self):
        blocked = self.store.reserve(
            jti="blocker", expires_at=time.time() + 60, actor=self.actor,
            target=LOCALE_FIXTURE_ID, locale="de", fixture=LOCALE_FIXTURE_ID,
        )
        self.assertEqual(blocked.status, "reserved")
        status, _, _ = await self.send(self.raw(headers=[
            ("Host", "localhost:8801"),
            ("Authorization", f"Bearer {self.bearer()}"),
            ("X-Operator-Approval", self.proof(jti="fresh")),
            ("X-Approved-Locale", "de"),
            ("Content-Length", "0"),
        ]))
        self.assertEqual(status, 409)
        self.assertEqual(self.upstream_calls, [], "a blocked fixture never reaches upstream")
        self.assertEqual([row[0] for row in self.used_rows()], ["blocker"], "the fresh approval was not consumed")
        # Reconciliation records the inspection and never releases the spent id.
        reconciled = self.store.reconcile(blocked.attempt.ref, outcome="applied", reason="verified_via_admin_events")
        self.assertEqual(reconciled.outcome, "applied", "the receipt must report the resolved outcome")
        self.assertEqual(reconciled.inspection_reason, "verified_via_admin_events")
        status, _, _ = await self.send(self.raw(headers=[
            ("Host", "localhost:8801"),
            ("Authorization", f"Bearer {self.bearer()}"),
            ("X-Operator-Approval", self.proof(jti="fresh")),
            ("X-Approved-Locale", "de"),
            ("Content-Length", "0"),
        ]))
        self.assertEqual(status, 200)
        self.assertEqual(len(self.upstream_calls), 1)
        replay = await self.send(self.raw(headers=[
            ("Host", "localhost:8801"),
            ("Authorization", f"Bearer {self.bearer()}"),
            ("X-Operator-Approval", self.proof(jti="blocker")),
            ("X-Approved-Locale", "de"),
            ("Content-Length", "0"),
        ]))
        self.assertEqual(replay[0], 409, "reconciliation never releases the consumed jti")
        with self.assertRaises(StoreError):
            self.store.reconcile(blocked.attempt.ref, outcome="applied", reason="verified_via_admin_events")
        with self.assertRaises(StoreError):
            self.store.reconcile("no-such-ref", outcome="applied", reason="verified_via_admin_events")
        with self.assertRaises(StoreError):
            self.store.reconcile(blocked.attempt.ref, outcome="applied", reason="free text with spaces!")

    async def test_rate_limit_counts_invalid_proofs_and_is_per_actor(self):
        for index in range(10):
            status, _, _ = await self.send(self.raw(headers=[
                ("Host", "localhost:8801"),
                ("Authorization", f"Bearer {self.bearer()}"),
                ("X-Operator-Approval", self.proof(jti=f"r{index}")),
                ("X-Approved-Locale", "de"),
                ("Content-Length", "0"),
            ]))
            self.assertEqual(status, 200, f"request {index}")
        overflow = await self.send(self.raw(headers=[
            ("Host", "localhost:8801"),
            ("Authorization", f"Bearer {self.bearer()}"),
            ("X-Operator-Approval", self.proof(jti="overflow")),
            ("X-Approved-Locale", "de"),
            ("Content-Length", "0"),
        ]))
        self.assertEqual(overflow[0], 429)
        self.assertEqual(json.loads(overflow[2]), {"error": "rate_limited"})
        self.assertNotIn("overflow", [row[0] for row in self.used_rows()], "a 429 consumes nothing")
        # An invalid proof from the same actor is rate limited before proof work.
        invalid = await self.send(self.raw(headers=[
            ("Host", "localhost:8801"),
            ("Authorization", f"Bearer {self.bearer()}"),
            ("X-Operator-Approval", self.proof(jti="bad", key=Ed25519PrivateKey.generate())),
            ("X-Approved-Locale", "de"),
            ("Content-Length", "0"),
        ]))
        self.assertEqual(invalid[0], 429)
        # An independent actor has its own bucket.
        other = await self.send(self.raw(headers=[
            ("Host", "localhost:8801"),
            ("Authorization", f"Bearer {self.bearer(subject=self.OTHER_SUBJECT)}"),
            ("X-Operator-Approval", self.proof(jti="other", subject=self.other_actor)),
            ("X-Approved-Locale", "de"),
            ("Content-Length", "0"),
        ]))
        self.assertEqual(other[0], 200)
        # Buckets persist across workers and restarts.
        restarted = GatewayStore(self.store.path)
        handler = self.build_handler(self.handler.delegate, store=restarted)
        self.handler = handler
        after = await self.send(self.raw(headers=[
            ("Host", "localhost:8801"),
            ("Authorization", f"Bearer {self.bearer()}"),
            ("X-Operator-Approval", self.proof(jti="after")),
            ("X-Approved-Locale", "de"),
            ("Content-Length", "0"),
        ]))
        self.assertEqual(after[0], 429)

    # -- upstream outcomes ---------------------------------------------------------
    async def test_definitive_upstream_rejection_is_recorded_and_frees_the_fixture(self):
        self.upstream_status = 404
        status, _, _ = await self.send(self.raw())
        self.assertEqual(status, 502)
        attempt = next(iter(self.store.unresolved()), None)
        self.assertIsNone(attempt, "a definitive rejection is not left unknown")
        self.upstream_status = 204
        again = await self.send(self.raw(headers=[
            ("Host", "localhost:8801"),
            ("Authorization", f"Bearer {self.bearer()}"),
            ("X-Operator-Approval", self.proof(jti="jti-2")),
            ("X-Approved-Locale", "de"),
            ("Content-Length", "0"),
        ]))
        self.assertEqual(again[0], 200, "the fixture is not blocked by a definitive rejection")

    async def test_ambiguous_upstream_failure_stays_unknown_and_blocks(self):
        self.upstream_status = 500
        status, _, _ = await self.send(self.raw())
        self.assertEqual(status, 504)
        open_attempts = self.store.unresolved()
        self.assertEqual(len(open_attempts), 1)
        self.assertEqual(open_attempts[0].outcome, "unknown")
        blocked = await self.send(self.raw(headers=[
            ("Host", "localhost:8801"),
            ("Authorization", f"Bearer {self.bearer()}"),
            ("X-Operator-Approval", self.proof(jti="jti-2")),
            ("X-Approved-Locale", "de"),
            ("Content-Length", "0"),
        ]))
        self.assertEqual(blocked[0], 409)
        self.assertEqual(len(self.upstream_calls), 1, "no automatic resubmission")

    async def test_transport_failure_and_redirect_are_never_retried(self):
        self.upstream_error = httpx.ReadTimeout("the response never arrived")
        status, _, _ = await self.send(self.raw())
        self.assertEqual(status, 504)
        self.assertEqual(len(self.upstream_calls), 1)
        self.assertEqual(self.store.unresolved()[0].outcome, "unknown")

    async def test_upstream_redirects_are_not_followed(self):
        def redirect(request):
            if request.method == "GET":
                return self._upstream(request)
            self.upstream_calls.append(request)
            return httpx.Response(302, headers={"location": "http://evil.example/redirect"})

        self.handler = self.build_handler(self.handler.delegate, upstream=redirect)
        status, _, _ = await self.send(self.raw())
        self.assertEqual(status, 504)
        self.assertEqual(len(self.upstream_calls), 1)

    async def test_unusable_fixture_profile_prevents_the_put(self):
        def unusable(request):
            self.upstream_calls.append(request)
            return httpx.Response(200, json={"id": LOCALE_FIXTURE_ID, "attributes": {"other": "invalid"}})

        self.handler = self.build_handler(self.handler.delegate, upstream=unusable)
        status, _, _ = await self.send(self.raw())
        self.assertEqual(status, 502)
        self.assertEqual([request.method for request in self.upstream_calls], ["GET"])
        self.assertEqual(self.store.unresolved(), [])

    async def test_reconciliation_cannot_clear_an_inflight_dispatch(self):
        async def upstream(request):
            if request.method == "GET":
                return self._upstream(request)
            attempt = self.store.unresolved()[0]
            operator_store = GatewayStore(self.store.path)
            with self.assertRaisesRegex(StoreError, "in-flight dispatch"):
                operator_store.reconcile(attempt.ref, outcome="rejected", reason="inspection")
            return httpx.Response(500)

        self.handler = self.build_handler(self.handler.delegate, upstream=upstream)
        status, _, _ = await self.send(self.raw())
        self.assertEqual(status, 504)
        attempt = self.store.unresolved()[0]
        self.store.reconcile(attempt.ref, outcome="rejected", reason="inspection")
        self.assertEqual(self.store.unresolved(), [])
        self.assertEqual([row[0] for row in self.used_rows()], ["jti-1"])

    # -- clock evidence ------------------------------------------------------------
    async def test_clock_evidence_gates_writes(self):
        stale = ClockEvidence("https://clock.example.test/", time.time() - 300, 0.0)
        skewed = ClockEvidence("https://clock.example.test/", time.time(), 5.0)
        for label, evidence in (("stale", stale), ("skewed", skewed)):
            with self.subTest(label=label):
                write_evidence(self.clock_gate.evidence_path, evidence)
                status, _, _ = await self.send(self.raw())
                self.assertEqual(status, 503)
        os.unlink(self.clock_gate.evidence_path)
        status, _, _ = await self.send(self.raw())
        self.assertEqual(status, 503, "missing evidence with an unreachable source disables writes")
        self.assertEqual(self.upstream_calls, [])
        self.assertEqual(self.used_rows(), [])
        # Stale evidence heals when the trusted source answers within budget.
        write_evidence(self.clock_gate.evidence_path, stale)
        def time_source(request):
            return httpx.Response(200, headers={"Date": format_datetime(datetime.now(UTC))})

        self.clock_gate.transport = httpx.MockTransport(time_source)
        status, _, _ = await self.send(self.raw())
        self.assertEqual(status, 200)

    # -- readiness and signer compatibility ------------------------------------------
    async def test_readiness_route_reports_without_permitting(self):
        delegate = DelegatedAdmin(self.config, transport=httpx.MockTransport(self._refuse), jwks=self)
        self.addAsyncCleanup(delegate.aclose)

        async def healthy():
            return {"socket": True, "store": True, "clock": True, "protocol": GATEWAY_PROTOCOL_VERSION}

        async def unhealthy():
            return {"socket": False, "store": True, "clock": False, "protocol": GATEWAY_PROTOCOL_VERSION}

        for readiness, expected in ((healthy, 200), (unhealthy, 503), (None, 503)):
            app = admin_gateway.build_app(delegate, readiness)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as client:
                response = await client.get("/__gateway_readiness")
            self.assertEqual(response.status_code, expected)

    def test_unmodified_signer_output_is_accepted_and_binds_to_the_bearer(self):
        # The compatibility contract: the signer this change did not touch produces
        # a proof the gateway accepts, and the actor derived from the verified
        # exchanged bearer is exactly the subject the signer bound.
        request = {
            "subject": self.actor, "realm": "lab", "tool": "set_user_locale", "action": "write",
            "target": LOCALE_FIXTURE_ID, "locale": "de", "resource": RESOURCE,
        }
        token = sign_approval.sign(request, self.approval_key, resource=RESOURCE)
        approval = self.verifier.verify_claims(
            token, tool="set_user_locale", action="write", target=LOCALE_FIXTURE_ID,
            subject=self.actor, realm="lab", locale="de",
        )
        self.assertTrue(approval.jti)
        self.assertEqual(approval.to_pep(), {"verified": True, "tool": "set_user_locale", "expiresIn": approval.expires_in})
        identity = DelegatedIdentity(issuer=ISSUER, subject=self.SUBJECT)
        self.assertEqual(identity.actor_id, self.actor)
        self.assertEqual(identity.actor_id, request["subject"])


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
        # A regex location must be quoted: nginx's parser treats an unquoted
        # brace (as in a UUID's {8}) as a block delimiter and fails the config.
        for line in edge.splitlines():
            if "location ~" in line:
                self.assertRegex(line.strip(), r'^location ~ "[^"]+"( \{)?$', line)
        # The checker's snapshot is taken inside each read location: the
        # auth_request subrequest re-runs the rewrite phase with its own URI, so
        # a server-level `set $admin_path $uri` is overwritten before the
        # checker reads it and every read is denied. Location-level sets run
        # only for the main request, which is exactly what the checker needs.
        first_location = edge.index("location = /__approved_locale_write")
        self.assertNotIn("set $admin_", edge[:first_location])
        self.assertEqual(edge.count("set $admin_method $request_method;"), 3)
        self.assertEqual(edge.count("set $admin_path $uri;"), 3)
        self.assertEqual(edge.count("set $admin_query $args;"), 3)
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

    def test_migration_stages_config_state_and_advances_the_revision_last(self):
        # The offline migrator replaces only the derived nginx files, imports the
        # legacy replay state, stages the gateway volumes and advances the revision
        # marker last; a rerun under the lock is idempotent.
        import migrate
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for part in (*bootstrap.LAYOUT, "relay", "approval-operator", "delegate", "approval-state",
                         "gateway-state", "approval-pub", "gateway-socket", "clock-evidence", "state"):
                (root / part).mkdir()
            private = Ed25519PrivateKey.generate()
            public = private.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            (root / "approval-operator" / "signer.key").write_bytes(
                private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            )
            (root / "delegate" / "approval.pub").write_bytes(public)
            (root / "edge" / "edge.crt").write_bytes(b"installed trust material must survive")
            (root / "edge" / "nginx.conf").write_text("listen 127.0.0.1:8801 ssl; # revision 3\n")
            (root / "state" / "origin").write_text("https://localhost:49443\ndelegated\n")
            revision = root / "state" / "edge-config-revision"
            revision.write_text("3\n")
            legacy = sqlite3.connect(root / "approval-state" / "used.sqlite3")
            legacy.execute("CREATE TABLE used (jti TEXT PRIMARY KEY, expires REAL NOT NULL)")
            legacy.execute("INSERT INTO used VALUES ('legacy-jti', ?)", (time.time() + 300,))
            legacy.commit()
            legacy.close()
            environment = {"DEMO_PROFILE": "delegated", "DEMO_PORT": "49443"}
            with mock.patch.object(migrate, "ROOT", root), mock.patch.dict(os.environ, environment), \
                    mock.patch.object(migrate, "_stage_config", side_effect=OSError("injected failure")), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertNotEqual(migrate.main(["--stage", "migrate"]), 0)
            self.assertEqual(revision.read_text().strip(), "3")
            store_path = root / "gateway-state" / "gateway.sqlite3"
            with sqlite3.connect(store_path) as database:
                original_expiry = database.execute("SELECT expires FROM used WHERE jti='legacy-jti'").fetchone()[0]
                database.execute("UPDATE used SET expires=expires+1 WHERE jti='legacy-jti'")
            with mock.patch.object(migrate, "ROOT", root), mock.patch.dict(os.environ, environment), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertNotEqual(migrate.main(["--stage", "migrate"]), 0)
            self.assertEqual(revision.read_text().strip(), "3")
            with sqlite3.connect(store_path) as database:
                database.execute("UPDATE used SET expires=? WHERE jti='legacy-jti'", (original_expiry,))
            with mock.patch.object(migrate, "ROOT", root), mock.patch.object(bootstrap.os, "chown"), \
                    mock.patch.object(bootstrap.os, "fchown"), mock.patch.dict(os.environ, environment), \
                    contextlib.redirect_stdout(io.StringIO()) as first:
                self.assertEqual(migrate.main(["--stage", "migrate"]), 0)
                self.assertIn("from revision 3 to", first.getvalue())
            self.assertEqual(revision.read_text().strip(), str(bootstrap.EDGE_CONFIG_REVISION))
            migrated = (root / "edge" / "nginx.conf").read_text()
            self.assertIn(f"listen {bootstrap.EDGE_ADMIN_ALIAS}:8801 ssl;", migrated)
            self.assertIn(f"set $mcp_backend {bootstrap.mcp_relay_backend('https://localhost:49443')};", migrated)
            self.assertIn("/__approved_locale_write", migrated)
            # The permissive prefix location that once let any method through is gone;
            # only the enumerated GET shapes and the write contract remain.
            self.assertNotIn("location ^~ /admin/realms/lab/", migrated)
            self.assertIn("location = /admin/realms/lab/clients", migrated)
            self.assertIn("location = /admin/realms/lab/users", migrated)
            self.assertIn('location ~ "^/admin/realms/lab/users/[0-9a-fA-F]{8}', migrated)
            self.assertIn("location / { return 404; }", migrated)
            self.assertIn("proxy_pass $edge_upstream:8801;", (root / "relay" / "nginx.conf").read_text())
            self.assertEqual((root / "edge" / "edge.crt").read_bytes(), b"installed trust material must survive")
            # The legacy consumed id and its exact expiry landed in the gateway store.
            store_db = sqlite3.connect(root / "gateway-state" / "gateway.sqlite3")
            self.assertEqual(store_db.execute("SELECT jti, expires FROM used").fetchall()[0][0], "legacy-jti")
            self.assertEqual(store_db.execute("SELECT value FROM meta WHERE key='imported_count'").fetchone()[0], "1")
            store_db.close()
            # The gateway's read-only public-key copy exists and matches.
            self.assertEqual((root / "approval-pub" / "approval.pub").read_bytes(), public)
            with mock.patch.object(migrate, "ROOT", root), mock.patch.object(bootstrap.os, "chown"), \
                    mock.patch.object(bootstrap.os, "fchown"), mock.patch.dict(os.environ, environment), \
                    contextlib.redirect_stdout(io.StringIO()) as second:
                self.assertEqual(migrate.main(["--stage", "migrate"]), 0)
                self.assertIn("already at the current revision", second.getvalue())
                self.assertEqual(migrate.main(["--stage", "verify"]), 0)

    def test_migration_refuses_a_forked_signer_key(self):
        import migrate
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for part in ("state", "approval-operator", "delegate", "approval-state", "gateway-state",
                         "approval-pub", "gateway-socket", "clock-evidence", "edge", "relay", "trust", "keycloak-config"):
                (root / part).mkdir()
            (root / "state" / "origin").write_text("https://localhost:49443\ndelegated\n")
            (root / "state" / "edge-config-revision").write_text("3\n")
            other = Ed25519PrivateKey.generate()
            (root / "approval-operator" / "signer.key").write_bytes(
                other.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            )
            (root / "delegate" / "approval.pub").write_bytes(b"not-the-corresponding-key\n")
            with mock.patch.object(migrate, "ROOT", root), contextlib.redirect_stdout(io.StringIO()):
                self.assertNotEqual(migrate.main(["--stage", "preflight"]), 0)

    def test_migration_treats_a_missing_replay_database_as_ambiguous(self):
        import migrate
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for part in ("state", "approval-operator", "delegate", "approval-state", "gateway-state",
                         "approval-pub", "gateway-socket", "clock-evidence", "edge", "relay", "trust", "keycloak-config"):
                (root / part).mkdir()
            private = Ed25519PrivateKey.generate()
            (root / "approval-operator" / "signer.key").write_bytes(
                private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            )
            (root / "delegate" / "approval.pub").write_bytes(
                private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
            )
            (root / "state" / "origin").write_text("https://localhost:49443\ndelegated\n")
            (root / "state" / "edge-config-revision").write_text("3\n")
            # A decisions log without its replay database is evidence of use: ambiguous.
            (root / "approval-state" / "decisions.jsonl").write_text('{"decision": "allow"}\n')
            with mock.patch.object(migrate, "ROOT", root), contextlib.redirect_stdout(io.StringIO()):
                self.assertNotEqual(migrate.main(["--stage", "migrate"]), 0)
            # A bootstrap seed marker alone does not prove an unused installation.
            (root / "approval-state" / "decisions.jsonl").unlink()
            (root / "approval-state" / ".initialized").write_bytes(b"")
            with mock.patch.object(migrate, "ROOT", root), mock.patch.object(bootstrap.os, "chown"), \
                    mock.patch.object(bootstrap.os, "fchown"), contextlib.redirect_stdout(io.StringIO()):
                self.assertNotEqual(migrate.main(["--stage", "migrate"]), 0)

    def test_bootstrap_fences_a_legacy_revision_instead_of_migrating_it(self):
        # A restart must never cross the approval boundary: the install keeps
        # serving disabled until the offline migrator has run.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for part in (*bootstrap.LAYOUT, "relay", "approval-operator", "delegate", "approval-state",
                         "gateway-state", "approval-pub", "gateway-socket", "clock-evidence", "state"):
                (root / part).mkdir()
            (root / "state" / "origin").write_text("https://localhost:49443\ndelegated")
            revision = root / "state" / "edge-config-revision"
            revision.write_text("3\n")
            environment = {"DEMO_PROFILE": "delegated", "DEMO_PORT": "49443"}
            with mock.patch.object(bootstrap, "ROOT", root), mock.patch.object(bootstrap.os, "chown"), \
                    mock.patch.object(bootstrap.os, "fchown"), mock.patch.dict(os.environ, environment), \
                    contextlib.redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError) as raised:
                bootstrap.install("https://localhost:49443")
            self.assertIn("offline approval-gateway migration", str(raised.exception))
            self.assertEqual(revision.read_text().strip(), "3", "the revision must not advance on a refused restart")
            revision.write_text("9\n")
            with mock.patch.object(bootstrap, "ROOT", root), mock.patch.object(bootstrap.os, "chown"), \
                    mock.patch.object(bootstrap.os, "fchown"), mock.patch.dict(os.environ, environment), \
                    contextlib.redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
                bootstrap.install("https://localhost:49443")

    def test_install_seeds_markers_only_in_volumes_without_image_mount_points(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for part in (*bootstrap.LAYOUT, "relay", "approval-operator", "delegate", "approval-state",
                         "gateway-state", "approval-pub", "gateway-socket", "clock-evidence", "desktop-fixtures", "state"):
                (root / part).mkdir()
            environment = {"DEMO_PROFILE": "delegated", "DEMO_PORT": "49443"}
            specs = {
                **{name: spec[3] for name, spec in bootstrap.LAYOUT.items()},
                "relay": bootstrap.RELAY_LAYOUT[3],
                "approval-operator": ("signer.key",),
                "delegate": ("approval.pub", "spire-agent"),
                "approval-state": (),
                "gateway-state": (),
                "approval-pub": ("approval.pub",),
                "gateway-socket": (),
                "clock-evidence": (),
                "desktop-fixtures": ("passwords.json",),
            }
            fake_files = {name: dict.fromkeys(filenames, b"seed") for name, filenames in specs.items()}
            with mock.patch.object(bootstrap, "ROOT", root), mock.patch.object(bootstrap.os, "chown"), \
                    mock.patch.object(bootstrap.os, "fchown"), \
                    mock.patch.object(bootstrap, "generated_files", lambda base, **kw: fake_files), \
                    mock.patch.dict(os.environ, environment), contextlib.redirect_stdout(io.StringIO()):
                bootstrap.install("https://localhost:49443")
            for part in ("workload", "approval-state", "gateway-state", "gateway-socket", "clock-evidence"):
                self.assertTrue((root / part / ".initialized").is_file(), part)
            # The gateway reads the public-key copy under its own uid: a public key
            # carries no secret, and a root-only 0400 would lock the writer out.
            self.assertEqual((root / "approval-pub" / "approval.pub").stat().st_mode & 0o777, 0o444)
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
        import migrate
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for part in (*bootstrap.LAYOUT, "relay", "approval-operator", "delegate", "approval-state",
                         "gateway-state", "approval-pub", "gateway-socket", "clock-evidence", "state"):
                (root / part).mkdir()
            private = Ed25519PrivateKey.generate()
            (root / "approval-operator" / "signer.key").write_bytes(
                private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            )
            (root / "delegate" / "approval.pub").write_bytes(
                private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
            )
            (root / "edge" / "nginx.conf").write_text("listen 127.0.0.1:8803 ssl; # revision 1\n")
            (root / "state" / "origin").write_text(f"{base}\ndelegated\n")
            (root / "state" / "edge-config-revision").write_text("3\n")
            with sqlite3.connect(root / "approval-state" / "used.sqlite3") as legacy:
                legacy.execute("CREATE TABLE used (jti TEXT PRIMARY KEY, expires REAL NOT NULL)")
            environment = {"DEMO_PROFILE": "delegated", "DEMO_PORT": "8803"}
            with mock.patch.object(migrate, "ROOT", root), mock.patch.object(bootstrap.os, "chown"), \
                    mock.patch.object(bootstrap.os, "fchown"), mock.patch.dict(os.environ, environment), \
                    contextlib.redirect_stdout(io.StringIO()) as migrated:
                self.assertEqual(migrate.main(["--stage", "migrate"]), 0)
            self.assertIn("revision 3 to", migrated.getvalue())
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
            for part in (*bootstrap.LAYOUT, "relay", "approval-operator", "delegate", "approval-state",
                         "gateway-state", "approval-pub", "gateway-socket", "clock-evidence", "desktop-fixtures", "state"):
                (root / part).mkdir()
            environment = {"DEMO_PROFILE": "delegated", "DEMO_PORT": "49443"}
            specs = {
                **{name: spec[3] for name, spec in bootstrap.LAYOUT.items()},
                "relay": bootstrap.RELAY_LAYOUT[3],
                "approval-operator": ("signer.key",),
                "delegate": ("approval.pub", "spire-agent"),
                "approval-state": (),
                "gateway-state": (),
                "approval-pub": ("approval.pub",),
                "gateway-socket": (),
                "clock-evidence": (),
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
        self.assertIn(f"http://127.0.0.1:{ADMIN_CHECK_PORT}/__gateway_readiness", block)
        # The port comes from the constant the nginx listener is built from, so the
        # compose file must not offer a second, drift-prone way to set it.
        self.assertNotIn("KC_MCP_ADMIN_CHECK_PORT", block)
        self.assertIn("edge-trust:/trust:ro", block)
        self.assertIn("entrypoint: [python, /app/mcp/admin_gateway.py]", block)
        self.assertNotIn("workload-socket", block)
        self.assertNotIn("delegate:", block)
        self.assertNotIn("pid:", block)
        # The gateway's state, socket and clock evidence are its own; the public
        # key arrives through a dedicated read-only mount and nothing else.
        self.assertIn("gateway-state:/gateway-state", block)
        self.assertIn("gateway-socket:/run/gateway-socket", block)
        self.assertIn("clock-evidence:/clock", block)
        self.assertIn("approval-pub:/approval-key:ro", block)
        self.assertIn('group_add: ["10006"]', block)
        # The write handler's inputs are explicit environment, never a replay DB
        # this sidecar could spend on MCP's behalf.
        self.assertIn("KC_MCP_GATEWAY_STATE_DB: /gateway-state/gateway.sqlite3", block)
        self.assertIn("KC_MCP_GATEWAY_WRITE_SOCKET: /run/gateway-socket/write.sock", block)
        self.assertNotIn("KC_MCP_APPROVAL_REPLAY_DB", block)
        # The clock is measured against the edge's nginx listener (it answers with
        # a Date header; the Keycloak build behind it does not), over the demo PKI.
        self.assertIn("KC_MCP_CLOCK_SOURCE_URL: ${KC_MCP_CLOCK_SOURCE_URL:-https://www.google.com/generate_204}", block)
        self.assertNotIn("KC_MCP_CLOCK_CA_FILE: /trust/edge-ca.pem", block)

    def test_the_edge_mounts_the_write_socket_read_only_and_the_mcp_has_no_replay_db(self):
        compose = (LAB / "deploy/docker/compose.delegated.yaml").read_text()
        # The edge connects to the socket but can never create or remove anything
        # in the shared directory; the gateway shares the same group.
        self.assertIn("gateway-socket:/run/gateway-socket:ro", compose)
        self.assertEqual(compose.count('group_add: ["10006"]'), 2)
        # MCP keeps its decisions log but no replay database: consumption is the
        # gateway's durable job.
        self.assertNotIn("KC_MCP_APPROVAL_REPLAY_DB", compose)
        self.assertIn("KC_MCP_AUDIT_LOG: /approvals/decisions.jsonl", compose)
        # The signer reads the clock evidence the gateway writes.
        self.assertIn("clock-evidence:/clock:ro", compose)
        # Every gateway volume exists exactly once in the volume list.
        volumes = compose[compose.index("\nvolumes:"):]
        for name in ("gateway-state:", "gateway-socket:", "clock-evidence:", "approval-pub:"):
            self.assertEqual(volumes.count("\n  " + name), 1, name)


if __name__ == "__main__":
    unittest.main()
