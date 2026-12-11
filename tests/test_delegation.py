"""Fail-closed exchange and operation shape tests using signed fixture tokens."""

from __future__ import annotations

import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs

from tests.test_server_gate import HAVE_MCP

if HAVE_MCP:
    import certifi
    import httpx
    import jwt
    from cryptography.hazmat.primitives.asymmetric import ec

    from auth import KeycloakAuthConfig, TokenClaims
    from delegation import (
        ACCESS_TOKEN_TYPE,
        ADMIN_READY_PATH,
        ADMIN_WRITE_PATH,
        GATEWAY_PROTOCOL_VERSION,
        PROTOCOL_HEADER,
        DelegatedAdmin,
        DelegationConfig,
        DelegationError,
        gateway_capability,
        operation_for,
    )
    from tool_registry import CLIENTS_READ, LOCALE_FIXTURE_ID, TOOLS_BY_NAME, USER_LOCALE, USERS_READ

ISSUER = "https://localhost:49448/realms/lab"
RESOURCE = "https://localhost:49448/mcp"
DESKTOP = "desktop"
INBOUND = "fixture-inbound-bearer"


@unittest.skipUnless(HAVE_MCP, "the MCP runtime is required for delegation tests")
class DelegationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        auth = KeycloakAuthConfig.from_env({
            "KC_ISSUER": ISSUER, "KC_MCP_RESOURCE_URL": RESOURCE,
            "KC_ALLOWED_CLIENT_IDS": DESKTOP, "KC_MCP_INTERACTIVE_CLIENT_IDS": DESKTOP,
        })
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.config = DelegationConfig(auth, "https://localhost:8801", certifi.where(), "mcp.demo", "/socket", "/exe")
        self.calls = []
        self.caller = TokenClaims(
            subject="subject", client_id=DESKTOP, scopes=frozenset({USERS_READ.scope}), realm="lab",
            expires_at=time.time() + 120, issuer=ISSUER, audience=RESOURCE,
            roles=frozenset({USERS_READ.role}), interactive=True,
        )

    async def get_key(self, kid):
        self.assertEqual(kid, "test-key")
        return self.key.public_key()

    def token(self, **overrides):
        now = int(time.time())
        claims = {
            "iss": ISSUER, "sub": self.caller.subject, "aud": self.config.admin_audience,
            "azp": USERS_READ.requester_audience(RESOURCE), "typ": "Bearer",
            "scope": f"kc-admin-api {USERS_READ.scope}", "iat": now, "exp": now + 40,
            **overrides,
        }
        return jwt.encode(claims, self.key, algorithm="ES256", headers={"kid": "test-key"})

    def provider(self, exchanged):
        def upstream(request):
            self.calls.append(request)
            if request.url.path.endswith("/token"):
                return httpx.Response(200, json={
                    "access_token": exchanged, "token_type": "Bearer", "issued_token_type": ACCESS_TOKEN_TYPE,
                })
            return httpx.Response(200, json=[{
                "id": "user-id", "username": "fixture", "enabled": True,
                "email": "fixture@example.invalid", "secret": "fixture-secret", "credentials": [{}],
            }])
        client = DelegatedAdmin(self.config, transport=httpx.MockTransport(upstream), jwks=self)
        self.addAsyncCleanup(client.aclose)
        return client

    def write_provider(self, exchanged, *, write_response, readiness_version=GATEWAY_PROTOCOL_VERSION):
        def upstream(request):
            self.calls.append(request)
            if request.url.path == ADMIN_READY_PATH:
                return httpx.Response(200, json={
                    "protocol": readiness_version, "clock": True, "store": True, "socket": True,
                })
            if request.url.path.endswith("/token"):
                return httpx.Response(200, json={
                    "access_token": exchanged, "token_type": "Bearer", "issued_token_type": ACCESS_TOKEN_TYPE,
                })
            return write_response(request)
        client = DelegatedAdmin(self.config, transport=httpx.MockTransport(upstream), jwks=self)
        self.addAsyncCleanup(client.aclose)
        return client

    def write_setup(self, exchanged):
        caller = TokenClaims(
            subject="subject", client_id=DESKTOP, scopes=frozenset({USER_LOCALE.scope}), realm="lab",
            expires_at=time.time() + 120, issuer=ISSUER, audience=RESOURCE,
            roles=frozenset({USER_LOCALE.role}), interactive=True,
        )
        bearer = self.token(azp=USER_LOCALE.requester_audience(RESOURCE), scope=f"kc-admin-api {USER_LOCALE.scope}")
        return caller, bearer

    async def test_approved_write_sends_the_exact_envelope(self):
        caller, bearer = self.write_setup(None)
        provider = self.write_provider(
            bearer,
            write_response=lambda request: httpx.Response(
                200, headers={PROTOCOL_HEADER: str(GATEWAY_PROTOCOL_VERSION)}, json={"updated": True}
            ),
        )
        with patch("delegation.fetch_svid", return_value="fixture-workload-assertion"):
            result = await provider.dispatch(
                TOOLS_BY_NAME["set_user_locale"], caller, INBOUND, approval="proof-token", user_id=LOCALE_FIXTURE_ID, locale="de"
            )
        self.assertEqual(result, {"updated": True, "user_id": LOCALE_FIXTURE_ID, "locale": "de"})
        readiness, exchange, write = self.calls
        self.assertEqual(str(readiness.url), "https://localhost:8801" + ADMIN_READY_PATH)
        self.assertNotIn("authorization", readiness.headers)
        self.assertEqual(write.method, "POST")
        self.assertEqual(str(write.url), "https://localhost:8801/__approved_locale_write")
        self.assertEqual(write.content, b"")
        self.assertEqual(write.headers["authorization"], f"Bearer {bearer}")
        self.assertEqual(write.headers["x-operator-approval"], "proof-token")
        self.assertEqual(write.headers["x-approved-locale"], "de")
        # Nothing in the envelope names a target, an upstream URL or a document.
        self.assertNotIn(LOCALE_FIXTURE_ID, str(write.url))

    async def test_write_without_a_proof_is_refused_before_the_network(self):
        caller, bearer = self.write_setup(None)
        provider = self.write_provider(bearer, write_response=lambda request: httpx.Response(599))
        with patch("delegation.fetch_svid") as fetched, self.assertRaises(DelegationError) as raised:
            await provider.dispatch(TOOLS_BY_NAME["set_user_locale"], caller, INBOUND, user_id=LOCALE_FIXTURE_ID, locale="de")
        self.assertIn("approval is required", str(raised.exception))
        fetched.assert_not_called()
        self.assertEqual(self.calls, [])

    async def test_gateway_protocol_mismatch_surfaces_unknown(self):
        caller, bearer = self.write_setup(None)
        provider = self.write_provider(bearer, write_response=lambda request: httpx.Response(200, json={"updated": True}))
        with patch("delegation.fetch_svid", return_value="fixture-workload-assertion"), self.assertRaises(DelegationError) as raised:
                await provider.dispatch(
                    TOOLS_BY_NAME["set_user_locale"], caller, INBOUND, approval="proof-token", user_id=LOCALE_FIXTURE_ID, locale="de"
                )
        self.assertIn("outcome is unknown", str(raised.exception))

    async def test_incompatible_gateway_prevents_exchange_and_dispatch(self):
        caller, bearer = self.write_setup(None)
        provider = self.write_provider(
            bearer, readiness_version=1, write_response=lambda request: httpx.Response(599),
        )
        with patch("delegation.fetch_svid") as fetched, self.assertRaisesRegex(DelegationError, "compatible write protocol"):
            await provider.dispatch(
                TOOLS_BY_NAME["set_user_locale"], caller, INBOUND, approval="proof-token", user_id=LOCALE_FIXTURE_ID, locale="de"
            )
        fetched.assert_not_called()
        self.assertEqual([request.url.path for request in self.calls], [ADMIN_READY_PATH])

    async def test_gateway_denials_map_to_fixed_operator_messages(self):
        caller, bearer = self.write_setup(None)
        for status, reason, expected in (
            (409, "approval_replayed", "already been used"),
            (409, "unresolved_attempt", "unresolved gateway write attempt"),
            (429, "rate_limited", "rate limit"),
            (503, "clock_unavailable", "clock-sync evidence"),
            (504, "upstream_unknown", "outcome is unknown"),
            (502, "upstream_rejected", "Keycloak refused"),
            (502, "", "indeterminate"),
            (500, "", "indeterminate"),
            (404, "", "refused the approved write"),
        ):
            with self.subTest(status=status, reason=reason):
                self.calls.clear()
                provider = self.write_provider(
                    bearer,
                    write_response=lambda request, status=status, reason=reason: httpx.Response(
                        status, json={"error": reason} if reason else {}
                    ),
                )
                with patch("delegation.fetch_svid", return_value="fixture-workload-assertion"), self.assertRaises(DelegationError) as raised:
                        await provider.dispatch(
                            TOOLS_BY_NAME["set_user_locale"], caller, INBOUND, approval="proof-token", user_id=LOCALE_FIXTURE_ID, locale="de"
                        )
                self.assertIn(expected, str(raised.exception))

    async def test_lost_gateway_response_surfaces_unknown_and_is_never_retried(self):
        caller, bearer = self.write_setup(None)

        def lost(request):
            raise httpx.ReadError("the response never arrived")

        provider = self.write_provider(bearer, write_response=lost)
        with patch("delegation.fetch_svid", return_value="fixture-workload-assertion"), self.assertRaises(DelegationError) as raised:
                await provider.dispatch(
                    TOOLS_BY_NAME["set_user_locale"], caller, INBOUND, approval="proof-token", user_id=LOCALE_FIXTURE_ID, locale="de"
                )
        self.assertIn("outcome is unknown", str(raised.exception))
        # Exactly one envelope was sent: no layer resubmits automatically.
        self.assertEqual([request.url.path for request in self.calls],
                         [ADMIN_READY_PATH, "/realms/lab/protocol/openid-connect/token", ADMIN_WRITE_PATH])

    async def test_unreachable_gateway_is_definitive_not_unknown(self):
        caller, bearer = self.write_setup(None)

        def refused(request):
            raise httpx.ConnectError("connection refused")

        provider = self.write_provider(bearer, write_response=refused)
        with patch("delegation.fetch_svid", return_value="fixture-workload-assertion"), self.assertRaises(DelegationError) as raised:
                await provider.dispatch(
                    TOOLS_BY_NAME["set_user_locale"], caller, INBOUND, approval="proof-token", user_id=LOCALE_FIXTURE_ID, locale="de"
                )
        self.assertIn("unreachable", str(raised.exception))
        self.assertNotIn("unknown", str(raised.exception))

    async def test_verified_distinct_token_and_projection(self):
        exchanged = self.token()
        provider = self.provider(exchanged)
        with patch("delegation.fetch_svid", return_value="fixture-workload-assertion") as fetched:
            result = await provider.dispatch(TOOLS_BY_NAME["list_users"], self.caller, INBOUND)
        self.assertEqual(result, [{"id": "user-id", "username": "fixture", "enabled": True}])
        fetch_args = fetched.call_args.args
        self.assertEqual(fetch_args[-2:], ("spiffe://mcp.demo/workload/mcp-exchange/keycloak.users.read", ISSUER))
        exchange, admin = self.calls
        self.assertEqual(parse_qs(exchange.content.decode())["subject_token"], [INBOUND])
        self.assertEqual(admin.headers["Authorization"], f"Bearer {exchanged}")
        self.assertEqual(str(admin.url).split("?")[0], "https://localhost:8801/admin/realms/lab/users")

    async def test_mismatched_or_overprivileged_token_stops_before_admin(self):
        for overrides in (
            {"sub": "other-subject"}, {"aud": [self.config.admin_audience, RESOURCE]},
            {"azp": CLIENTS_READ.requester_audience(RESOURCE)}, {"typ": "ID"},
            {"scope": f"kc-admin-api {USERS_READ.scope} {CLIENTS_READ.scope}"},
            {"resource_access": {"realm-management": {"roles": ["manage-users"]}}},
            {"exp": int(time.time()) + 120},
        ):
            with self.subTest(overrides=overrides):
                self.calls.clear()
                provider = self.provider(self.token(**overrides))
                with patch("delegation.fetch_svid", return_value="fixture-workload-assertion"), self.assertRaises(DelegationError):
                    await provider.dispatch(TOOLS_BY_NAME["list_users"], self.caller, INBOUND)
                self.assertEqual([request.url.path for request in self.calls], ["/realms/lab/protocol/openid-connect/token"])

    async def test_wrong_grant_stops_before_svid_or_network(self):
        provider = self.provider(self.token())
        with patch("delegation.fetch_svid") as fetched, self.assertRaises(DelegationError):
            await provider.dispatch(TOOLS_BY_NAME["list_clients"], self.caller, INBOUND)
        fetched.assert_not_called()
        self.assertEqual(self.calls, [])

    def test_locale_operation_uses_the_write_envelope_and_the_put_route_is_gone(self):
        spec = TOOLS_BY_NAME["set_user_locale"]
        operation = operation_for(spec, user_id=LOCALE_FIXTURE_ID, locale="de")
        # The gateway builds the upstream PUT itself; MCP only sends the envelope.
        self.assertEqual((operation.method, operation.path), ("POST", ADMIN_WRITE_PATH))
        self.assertIsNone(operation.body)
        self.assertIsNone(operation.query)
        path = self.config.admin_path + f"/users/{LOCALE_FIXTURE_ID}"
        self.assertIsNone(gateway_capability(self.config.admin_path, "PUT", path))
        self.assertEqual(gateway_capability(self.config.admin_path, "GET", path), USERS_READ)
        self.assertIsNone(gateway_capability(self.config.admin_path, "POST", path))
        self.assertIsNone(gateway_capability(self.config.admin_path, "POST", ADMIN_WRITE_PATH))
        with self.assertRaises(DelegationError):
            operation_for(spec, user_id="unmanaged", locale="de")
