#!/usr/bin/env python3
"""The private Admin gateway: read checker plus the only approved-write constructor.

Run:
    python3 mcp/admin_gateway.py
    python3 mcp/admin_gateway.py --check
    python3 mcp/admin_gateway.py --reconcile <ref> --mark applied|rejected --reason <token>

Two servers, one process, one trust boundary:

* the **loopback checker** (127.0.0.1, nginx `auth_request`) answers the read
  question per Admin request — may this bearer perform exactly this method,
  normalized path and query? — and now also a readiness question for the
  container healthcheck. It decides from the four headers nginx sets and nothing
  else; an unreadable request is a denial.
* the **write handler** lives *only* on a filesystem Unix socket shared with the
  edge. It serves exactly one contract: `POST /__approved_locale_write` with an
  empty body, no query, one Authorization bearer, one signed proof in
  `X-Operator-Approval` and one `X-Approved-Locale`. Its first HTTP parser is a
  purpose-built strict reader that rejects ambiguous framing, duplicate headers
  (even identical ones), malformed or oversized values, nonempty bodies and
  noncanonical targets. There is no PUT route anywhere: the gateway verifies the
  exchanged bearer for the locale-write capability, derives the actor from its
  verified issuer and subject, independently verifies the proof for that actor,
  applies a persisted per-actor rate limit, spends the approval atomically with
  a durable `unknown` attempt, and only then constructs the upstream Keycloak
  PUT in trusted code — fixed destination, locale-only JSON, the verified
  bearer as the only authorization, no redirects, no retries.

A denial at any pre-send stage consumes nothing. An outcome that cannot be
established stays `unknown` and blocks further fixture writes until an operator
reconciles it with `--reconcile`; reconciliation never releases a spent jti.
No JWT, bearer, proof, body or raw exception text is ever logged or returned.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import json
import os
import stat
import sys
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from approval import ApprovalError, ApprovalVerifier, VerifiedApproval
from auth import KeycloakAuthConfig, TokenError, bearer_from_header
from clock_evidence import (
    DEFAULT_MAX_AGE_SECONDS,
    DEFAULT_SKEW_BUDGET_SECONDS,
    DEFAULT_SOURCE_URL,
    ClockEvidenceError,
    load_evidence,
    measure,
    write_evidence,
)
from delegation import (
    ADMIN_CHECK_PATH,
    ADMIN_CHECK_PORT,
    ADMIN_READY_PATH,
    ADMIN_WRITE_PATH,
    ATTEMPT_HEADER,
    GATEWAY_PROTOCOL_VERSION,
    PROTOCOL_HEADER,
    DelegatedAdmin,
    DelegationConfig,
    DelegationError,
    gateway_capability,
)
from gateway_store import (
    EXPIRED,
    REPLAYED,
    RESERVE,
    SCHEMA_VERSION,
    STORE_BINDING_FILE,
    UNRESOLVED,
    GatewayStore,
    StoreError,
)
from tool_registry import LOCALE_FIXTURE_ID, LOCALES, TOOLS_BY_NAME, USER_LOCALE

ALLOW = 204
DENY = 403
PORT_ENV = "KC_MCP_ADMIN_CHECK_PORT"
# The gateway's own configuration lineage: the revision of the rendered edge
# configuration this build serves. Recorded in the store at creation and
# re-checked on every start so a store from another lineage is never adopted.
GATEWAY_CONFIG_REVISION = 4
WRITE_SOCKET_ENV = "KC_MCP_GATEWAY_WRITE_SOCKET"
STATE_DB_ENV = "KC_MCP_GATEWAY_STATE_DB"
UPSTREAM_ORIGIN_ENV = "KC_MCP_GATEWAY_KEYCLOAK_ORIGIN"
APPROVAL_KEY_ENV = "KC_MCP_APPROVAL_PUBLIC_KEY_FILE"
APPROVAL_ISSUER_ENV = "KC_MCP_APPROVAL_ISSUER"
APPROVAL_AUDIENCE_ENV = "KC_MCP_APPROVAL_AUDIENCE"
APPROVAL_TTL_ENV = "KC_MCP_APPROVAL_MAX_TTL"
SOCKET_GID_ENV = "KC_MCP_GATEWAY_SOCKET_GID"
DEFAULT_SOCKET_GID = 10006
CLOCK_SOURCE_ENV = "KC_MCP_CLOCK_SOURCE_URL"
CLOCK_CA_ENV = "KC_MCP_CLOCK_CA_FILE"
CLOCK_EVIDENCE_ENV = "KC_MCP_CLOCK_EVIDENCE_FILE"
CLOCK_MAX_AGE_ENV = "KC_MCP_CLOCK_MAX_AGE"
CLOCK_SKEW_ENV = "KC_MCP_CLOCK_SKEW_BUDGET"
FAULT_ENV = "KC_MCP_GATEWAY_FAULT"
FAULTS = ("pre-send", "post-apply")

# --- the write route's wire contract bounds ---------------------------------
MAX_REQUEST_LINE = 256
MAX_HEADER_BLOCK = 8192
MAX_HEADERS = 24
MAX_HEADER_VALUE = 2048
MAX_UPSTREAM_RESPONSE = 65536
PROOF_HEADER = "x-operator-approval"
LOCALE_HEADER = "x-approved-locale"
# Exactly what the edge may forward: nginx's own framing headers plus the three
# contract headers. Anything else — including a second copy of a security header
# smuggled under another name — is a contract violation.
ALLOWED_HEADERS = frozenset(
    {
        "host",
        "connection",
        "content-length",
        "content-type",
        "accept",
        "accept-encoding",
        "user-agent",
        "authorization",
        PROOF_HEADER,
        LOCALE_HEADER,
    }
)
# Upstream statuses that establish the write was *not* applied. Everything else
# — 5xx, 3xx, a transport failure, a timeout — leaves the attempt `unknown`.
DEFINITIVE_REJECTIONS = frozenset({400, 401, 403, 404, 405, 409, 410, 412, 413, 422, 429})
_WRITE_SPEC = TOOLS_BY_NAME["set_user_locale"]


class RequestViolation(Exception):
    def __init__(self, reason: str, *, status: int = 400) -> None:
        super().__init__(reason)
        self.reason = reason
        self.status = status


@dataclass(frozen=True)
class ParsedRequest:
    headers: dict[str, str]


def _parse_request_line(line: bytes) -> None:
    try:
        text = line.decode("ascii")
    except UnicodeDecodeError as exc:
        raise RequestViolation("malformed_request") from exc
    if len(line) > MAX_REQUEST_LINE:
        raise RequestViolation("oversized_request_line")
    parts = text.split(" ")
    if len(parts) != 3 or parts[0] != "POST" or parts[1] != ADMIN_WRITE_PATH or parts[2] != "HTTP/1.1":
        # One canonical target, one canonical method. A query, a fragment, a
        # trailing slash, a doubled slash, HEAD or PUT are all violations; the
        # parser never guesses which variant was meant.
        raise RequestViolation("malformed_request")


def _parse_headers(lines: list[bytes]) -> dict[str, str]:
    headers: dict[str, str] = {}
    if len(lines) > MAX_HEADERS:
        raise RequestViolation("too_many_headers")
    for line in lines:
        if not line:
            continue
        if line[:1] in (b" ", b"\t"):
            raise RequestViolation("malformed_request")  # obs-fold
        name, separator, value = line.partition(b":")
        if not separator or not name:
            raise RequestViolation("malformed_request")
        try:
            field = name.decode("ascii").lower()
        except UnicodeDecodeError as exc:
            raise RequestViolation("malformed_request") from exc
        if not field or any(character not in "abcdefghijklmnopqrstuvwxyz0123456789-_" for character in field):
            raise RequestViolation("malformed_request")
        if field not in ALLOWED_HEADERS:
            raise RequestViolation("unsupported_header")
        if field in headers:
            # Duplicate security headers are rejected even when identical: the
            # contract is exactly one of each, and a second copy is an attempt
            # to make two parsers disagree about which value is authoritative.
            raise RequestViolation("duplicate_header")
        if len(value) > MAX_HEADER_VALUE + 1:
            raise RequestViolation("oversized_header")
        try:
            decoded = value.decode("ascii")
        except UnicodeDecodeError as exc:
            raise RequestViolation("malformed_request") from exc
        if any(ord(character) < 32 or ord(character) == 127 for character in decoded):
            raise RequestViolation("malformed_request")
        headers[field] = decoded.lstrip(" \t")
    return headers


async def _read_request(reader: asyncio.StreamReader) -> ParsedRequest:
    try:
        block = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
    except asyncio.LimitOverrunError as exc:
        raise RequestViolation("oversized_request") from exc
    except (asyncio.IncompleteReadError, TimeoutError, OSError) as exc:
        raise RequestViolation("malformed_request") from exc
    if len(block) > MAX_HEADER_BLOCK:
        raise RequestViolation("oversized_request")
    lines = block.split(b"\r\n")
    _parse_request_line(lines[0])
    return ParsedRequest(headers=_parse_headers(lines[1:-1]))


class ClockGate:
    """Fresh clock-sync evidence, measured against the trusted source on demand."""

    # Readers (the operator signer, the write path) accept evidence up to the
    # full max_age. The gate re-measures once evidence is this close to that
    # boundary, so a reader never sees evidence that aged out between two of
    # its own checks: the file stays fresh for the whole window its consumers
    # promise, instead of flapping stale for one healthcheck interval.
    REFRESH_MARGIN_SECONDS = 30.0

    def __init__(
        self,
        source_url: str,
        evidence_path: str,
        *,
        max_age: float,
        skew_budget: float,
        clock=time.time,
        transport=None,
    ) -> None:
        self.source_url = source_url
        self.evidence_path = evidence_path
        self.max_age = max_age
        self.skew_budget = skew_budget
        self.clock = clock
        self.transport = transport
        self.last_error = ""

    def is_valid(self) -> bool:
        try:
            load_evidence(self.evidence_path, clock=self.clock, max_age=self.max_age, skew_budget=self.skew_budget,
                          expected_source=self.source_url)
            return True
        except (ClockEvidenceError, OSError):
            return False

    async def ensure(self) -> bool:
        try:
            load_evidence(
                self.evidence_path, clock=self.clock,
                max_age=max(0.0, self.max_age - self.REFRESH_MARGIN_SECONDS),
                skew_budget=self.skew_budget, expected_source=self.source_url,
            )
            self.last_error = ""
            return True
        except (ClockEvidenceError, OSError):
            pass
        try:
            evidence = await asyncio.to_thread(
                measure, self.source_url, clock=self.clock, skew_budget=self.skew_budget, transport=self.transport
            )
            write_evidence(self.evidence_path, evidence)
            self.last_error = ""
            return True
        except (ClockEvidenceError, OSError) as exc:
            self.last_error = getattr(exc, "args", ("clock evidence unavailable",))[0]
            return False


class ApprovedWriteHandler:
    """The one component that constructs the upstream locale write."""

    def __init__(
        self,
        *,
        delegate: DelegatedAdmin,
        verifier: ApprovalVerifier,
        store: GatewayStore,
        clock_gate: ClockGate,
        upstream_origin: str,
        fault: str = "",
        clock=time.time,
        upstream_transport=None,
        store_binding: tuple[str, str, int] | None = None,
    ) -> None:
        self.delegate = delegate
        self.verifier = verifier
        self.store = store
        self.store_binding = store_binding
        self.clock_gate = clock_gate
        self.upstream_origin = upstream_origin
        self.fault = fault
        self.clock = clock
        self._upstream = httpx.AsyncClient(
            trust_env=False, follow_redirects=False, transport=upstream_transport,
            timeout=httpx.Timeout(8.0, connect=3.0),
        )

    def store_is_current(self) -> bool:
        if self.store_binding is None:
            return bool(self.store.store_id())
        return self.store.matches_installation(*self.store_binding)

    async def aclose(self) -> None:
        await self._upstream.aclose()

    # -- response plumbing ---------------------------------------------------
    @staticmethod
    def _respond(writer: asyncio.StreamWriter, status: int, reason: str, *, attempt: str = "") -> None:
        payload = {"error": reason} if status != 200 else {"updated": True}
        body = json.dumps(payload, sort_keys=True).encode()
        head = (
            f"HTTP/1.1 {status} {'OK' if status == 200 else 'Error'}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"{PROTOCOL_HEADER}: {GATEWAY_PROTOCOL_VERSION}\r\n"
            f"Connection: close\r\n"
        )
        if attempt:
            head += f"{ATTEMPT_HEADER}: {attempt}\r\n"
        writer.write(head.encode("ascii") + b"\r\n" + body)

    # -- the request pipeline --------------------------------------------------
    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        status, reason, attempt = 400, "malformed_request", ""
        try:
            status, reason, attempt = await self._process(reader)
        except RequestViolation as violation:
            status, reason = violation.status, violation.reason
        except Exception as exc:  # an internal failure denies; it never allows
            print(f"keycloak-mcp-admin-gateway: write denied after {type(exc).__name__}", file=sys.stderr)
            status, reason = 500, "gateway_error"
        try:
            self._respond(writer, status, reason, attempt=attempt)
            await writer.drain()
        except (ConnectionResetError, BrokenPipeError):
            pass
        finally:
            writer.close()

    async def _process(self, reader: asyncio.StreamReader) -> tuple[int, str, str]:
        request = await _read_request(reader)
        headers = request.headers
        for required in ("authorization", PROOF_HEADER, LOCALE_HEADER):
            if required not in headers:
                raise RequestViolation("malformed_request")
        content_length = headers.get("content-length", "0")
        if not content_length.isascii() or not content_length.isdecimal():
            raise RequestViolation("malformed_request")
        if content_length != "0":
            raise RequestViolation("nonempty_body")

        token = await self._verified_bearer(headers["authorization"])
        identity = await self._verify_capability(token)
        actor = identity.actor_id

        if not await self.clock_gate.ensure():
            return 503, "clock_unavailable", ""
        try:
            allowed = self.store.rate_limit(actor)
        except StoreError:
            # A store failure before dispatch denies; it never spends or sends.
            return 503, "store_unavailable", ""
        if not allowed:
            return 429, "rate_limited", ""

        locale = headers[LOCALE_HEADER]
        if locale not in LOCALES:
            return 400, "unsupported_locale", ""
        try:
            approval = self.verifier.verify_claims(
                headers[PROOF_HEADER],
                tool=_WRITE_SPEC.name,
                action=_WRITE_SPEC.tier,
                target=LOCALE_FIXTURE_ID,
                subject=actor,
                realm=self.delegate.config.auth.realm,
                locale=locale,
            )
        except ApprovalError:
            return 403, "approval_rejected", ""

        try:
            with self.store.dispatch_lock():
                if not self.store_is_current():
                    return 503, "store_unavailable", ""
                return await self._dispatch_approved(token, actor, locale, approval)
        except StoreError:
            return 503, "store_unavailable", ""

    async def _dispatch_approved(
        self, token: str, actor: str, locale: str, approval: VerifiedApproval
    ) -> tuple[int, str, str]:
        try:
            reservation = self.store.reserve(
                jti=approval.jti,
                expires_at=approval.expires_at,
                actor=actor,
                target=LOCALE_FIXTURE_ID,
                locale=locale,
                fixture=LOCALE_FIXTURE_ID,
            )
        except StoreError:
            # Disk, lock or commit failure before dispatch denies the request.
            return 503, "store_unavailable", ""
        if reservation.status == UNRESOLVED:
            return 409, "unresolved_attempt", ""
        if reservation.status == REPLAYED:
            return 409, "approval_replayed", ""
        if reservation.status == EXPIRED:
            return 403, "approval_expired", ""
        if reservation.status != RESERVE or reservation.attempt is None:
            return 503, "store_unavailable", ""
        ref = reservation.attempt.ref

        if self.fault == "pre-send":
            # Deterministic acceptance fault: the attempt is committed and spent,
            # then the process dies before any upstream send.
            os._exit(70)

        upstream_status = await self._upstream_write(token, locale)
        if upstream_status == 204:
            if self.fault == "post-apply":
                # Deterministic acceptance fault: Keycloak applied the write, then
                # the process dies before the outcome is recorded or answered.
                os._exit(71)
            try:
                self.store.mark(ref, "applied")
            except StoreError:
                return 500, "gateway_error", ""
            return 200, "", ref
        if upstream_status in DEFINITIVE_REJECTIONS:
            try:
                self.store.mark(ref, "rejected")
            except StoreError:
                return 500, "gateway_error", ""
            return 502, "upstream_rejected", ""
        # Lost response, ambiguous failure, timeout: the attempt stays unknown and
        # blocks the fixture until an operator reconciles it. Never retried.
        return 504, "upstream_unknown", ""

    async def _verified_bearer(self, authorization: str) -> str:
        try:
            return bearer_from_header(authorization)
        except TokenError as exc:
            raise RequestViolation("bearer_rejected", status=403) from exc

    async def _verify_capability(self, token: str):
        try:
            return await self.delegate.verify_token(token, USER_LOCALE)
        except (TokenError, DelegationError) as exc:
            raise RequestViolation("bearer_rejected", status=403) from exc

    async def _upstream_write(self, token: str, locale: str) -> int:
        """Preserve the current fixture profile and submit one fixed-destination PUT."""
        url = self.upstream_origin + self.delegate.config.admin_path + f"/users/{LOCALE_FIXTURE_ID}"
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        try:
            async with asyncio.timeout(5), self._upstream.stream("GET", url, headers=headers) as response:
                if response.status_code != 200:
                    return 412
                document = bytearray()
                async for chunk in response.aiter_bytes():
                    document.extend(chunk)
                    if len(document) > MAX_UPSTREAM_RESPONSE:
                        return 412
                profile = json.loads(document)
        except (httpx.HTTPError, TimeoutError, ValueError):
            return 412  # no PUT has been sent
        if not isinstance(profile, dict) or profile.get("id") != LOCALE_FIXTURE_ID:
            return 412
        attributes = profile.get("attributes", {})
        if not isinstance(attributes, dict) or any(
            not isinstance(values, list) or any(not isinstance(value, str) for value in values)
            for values in attributes.values()
        ):
            return 412
        # Keycloak replaces omitted writable profile attributes when the request
        # includes an attribute map. The read and write use the same fixed user.
        body = {field: profile[field] for field in ("username", "firstName", "lastName", "email") if field in profile}
        if any(not isinstance(value, str) for value in body.values()):
            return 412
        body["attributes"] = {**attributes, "locale": [locale]}
        try:
            async with asyncio.timeout(8), self._upstream.stream("PUT", url, json=body, headers=headers) as response:
                size = 0
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if size > MAX_UPSTREAM_RESPONSE:
                        return 599  # oversized: ambiguous, treated as unknown
                return response.status_code
        except (httpx.HTTPError, TimeoutError, ValueError):
            return 598  # transport failure: ambiguous, treated as unknown


def write_handler_factory(delegate: DelegatedAdmin, env: Mapping[str, str] | None, **overrides):
    """Build the write handler from the gateway environment; every input is explicit."""
    values = dict(os.environ if env is None else env)
    key_path = (values.get(APPROVAL_KEY_ENV) or "").strip()
    audience = (values.get(APPROVAL_AUDIENCE_ENV) or "").strip()
    if not key_path or not audience:
        raise DelegationError("The write handler requires the approval public key and audience")
    from cryptography.hazmat.primitives import serialization

    try:
        with open(key_path, "rb") as handle:
            key_bytes = handle.read()
        public_key = serialization.load_pem_public_key(key_bytes)
    except (OSError, ValueError) as exc:
        raise DelegationError(f"cannot load {APPROVAL_KEY_ENV}") from exc
    try:
        max_ttl = int(values.get(APPROVAL_TTL_ENV) or "90")
    except ValueError as exc:
        raise DelegationError(f"{APPROVAL_TTL_ENV} must be an integer") from exc
    if max_ttl <= 0:
        raise DelegationError(f"{APPROVAL_TTL_ENV} must be positive")
    verifier = ApprovalVerifier(
        public_key,
        issuer=(values.get(APPROVAL_ISSUER_ENV) or "keycloak-mcp-approval").strip(),
        audience=audience,
        max_ttl=max_ttl,
    )
    store = GatewayStore(overrides.pop("state_db", None) or _required(values, STATE_DB_ENV), initialize=False)
    key_fingerprint = hashlib.sha256(key_bytes).hexdigest()
    try:
        store_id = Path(key_path).with_name(STORE_BINDING_FILE).read_text().strip()
    except OSError as exc:
        raise StoreError("The gateway replay store binding is missing") from exc
    store_binding = store_id, key_fingerprint, GATEWAY_CONFIG_REVISION
    if not store.matches_installation(*store_binding):
        raise StoreError("The gateway replay store does not match the installation")
    upstream = (overrides.pop("upstream_origin", None) or values.get(UPSTREAM_ORIGIN_ENV) or "http://keycloak:8080").strip()
    endpoint = urlsplit(upstream)
    if (
        endpoint.scheme not in ("http", "https")
        or not endpoint.hostname
        or endpoint.path
        or endpoint.query
        or endpoint.fragment
        or endpoint.username
        or endpoint.password
    ):
        raise DelegationError(f"{UPSTREAM_ORIGIN_ENV} must be a bare http(s) origin")
    fault = (values.get(FAULT_ENV) or "").strip()
    if fault and fault not in FAULTS:
        raise DelegationError(f"{FAULT_ENV} must be one of {', '.join(FAULTS)}")
    # The operator configures an independent synchronized HTTPS time source.
    clock_ca = (values.get(CLOCK_CA_ENV) or "").strip()
    try:
        clock_transport = httpx.HTTPTransport(verify=clock_ca) if clock_ca else None
    except (OSError, ValueError) as exc:
        raise DelegationError(f"cannot load {CLOCK_CA_ENV}") from exc
    clock_gate = ClockGate(
        overrides.pop("clock_source", None) or (values.get(CLOCK_SOURCE_ENV) or "").strip() or DEFAULT_SOURCE_URL,
        overrides.pop("clock_evidence", None) or _required(values, CLOCK_EVIDENCE_ENV),
        max_age=float(values.get(CLOCK_MAX_AGE_ENV) or DEFAULT_MAX_AGE_SECONDS),
        skew_budget=float(values.get(CLOCK_SKEW_ENV) or DEFAULT_SKEW_BUDGET_SECONDS),
        transport=clock_transport,
    )
    return ApprovedWriteHandler(
        delegate=delegate,
        verifier=verifier,
        store=store,
        clock_gate=clock_gate,
        upstream_origin=upstream.rstrip("/"),
        fault=fault,
        store_binding=store_binding,
        **overrides,
    )


def _required(values: Mapping[str, str], key: str) -> str:
    value = (values.get(key) or "").strip()
    if not value:
        raise DelegationError(f"{key} is required for the approved write handler")
    return value


async def check(
    delegate: DelegatedAdmin, method: str, path: str, query: str, authorization: str | None
) -> int:
    """Return the status the gateway should act on: 204 for this exact request, else 403."""
    capability = gateway_capability(delegate.config.admin_path, method, path, query)
    if capability is None:
        return DENY
    try:
        await delegate.verify_token(bearer_from_header(authorization), capability)
    except (TokenError, DelegationError):
        return DENY
    return ALLOW


def build_app(delegate: DelegatedAdmin, readiness=None) -> Starlette:
    async def admin_check(request: Request) -> Response:
        try:
            status = await check(
                delegate,
                request.headers.get("x-admin-method", ""),
                request.headers.get("x-admin-path", ""),
                request.headers.get("x-admin-query", ""),
                request.headers.get("authorization"),
            )
        except Exception as exc:  # an unreadable request denies; it never allows
            print(f"keycloak-mcp-admin-gateway: denied after {type(exc).__name__}", file=sys.stderr)
            status = DENY
        return Response(status_code=status)

    async def gateway_readiness(_request: Request) -> Response:
        # The healthcheck and the private TLS handoff ask if the gateway is ready
        # (socket, store, clock, protocol). It answers a status, never a permit.
        # The readiness call re-measures stale clock evidence, so a healthy
        # container heals its own evidence instead of flapping unhealthy.
        report = await readiness() if readiness is not None else {}
        ready = bool(report) and all(report.get(key) for key in ("socket", "store", "clock"))
        return Response(
            content=json.dumps(report, sort_keys=True),
            status_code=200 if ready else 503,
            media_type="application/json",
        )

    return Starlette(
        routes=[
            Route(ADMIN_CHECK_PATH, admin_check, methods=["GET"]),
            Route(ADMIN_READY_PATH, gateway_readiness, methods=["GET"]),
        ]
    )


def config_from_env(env: Mapping[str, str] | None = None) -> DelegationConfig:
    values = dict(os.environ if env is None else env)
    return DelegationConfig.for_gateway(KeycloakAuthConfig.from_env(values), values)


def port_from_env(env: Mapping[str, str] | None = None) -> int:
    value = (dict(os.environ if env is None else env).get(PORT_ENV) or "").strip() or str(ADMIN_CHECK_PORT)
    if not value.isascii() or not value.isdecimal() or not 1 <= int(value) <= 65535:
        raise DelegationError(f"{PORT_ENV} must be a TCP port from 1 to 65535")
    return int(value)


def _socket_gid(values: Mapping[str, str]) -> int:
    value = (values.get(SOCKET_GID_ENV) or "").strip() or str(DEFAULT_SOCKET_GID)
    if not value.isascii() or not value.isdecimal() or not 1 <= int(value) <= 65535:
        raise DelegationError(f"{SOCKET_GID_ENV} must be a gid from 1 to 65535")
    return int(value)


def _prepare_socket(path: str, gid: int) -> None:
    """Own the Unix socket: stale file removed, bound later, then 0660 to the shared group."""
    if gid not in os.getgroups():
        raise DelegationError(f"this process is not a member of the socket group {gid}")
    directory = os.path.dirname(path)
    if not directory or not os.path.isdir(directory):
        raise DelegationError("The gateway socket directory does not exist")
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise DelegationError("A stale gateway socket cannot be removed") from exc


async def _serve_unix(handler: ApprovedWriteHandler, path: str, gid: int) -> None:
    server = await asyncio.start_unix_server(handler.handle, path=path, limit=MAX_HEADER_BLOCK + 1024)
    try:
        os.chmod(path, 0o660)
        os.chown(path, -1, gid)
    except OSError as exc:
        server.close()
        raise DelegationError("The gateway socket permissions could not be set") from exc
    async with server:
        await server.serve_forever()


def _readiness_report(handler: ApprovedWriteHandler | None, socket_path: str) -> dict:
    socket_ready = False
    if socket_path and os.path.exists(socket_path):
        try:
            socket_ready = stat.S_ISSOCK(os.stat(socket_path).st_mode)
        except OSError:
            socket_ready = False
    store_ready = clock_ready = False
    if handler is not None:
        try:
            store_ready = handler.store_is_current()
        except StoreError:
            store_ready = False
        clock_ready = handler.clock_gate.is_valid()
    return {
        "protocol": GATEWAY_PROTOCOL_VERSION,
        "schema": SCHEMA_VERSION,
        "socket": socket_ready,
        "store": store_ready,
        "clock": clock_ready,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="keycloak-mcp-admin-gateway", description="Private Admin request checker and approved-write gateway")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=None, help=f"defaults to ${PORT_ENV} or {ADMIN_CHECK_PORT}")
    parser.add_argument("--check", action="store_true", help="validate the configuration and exit")
    parser.add_argument("--reconcile", metavar="REF", help="operator inspection: resolve an open attempt reference")
    parser.add_argument("--mark", choices=("applied", "rejected"), help="with --reconcile: the inspected outcome")
    parser.add_argument("--reason", help="with --reconcile: a bounded lowercase inspection token")
    parser.add_argument("--unresolved", action="store_true", help="operator inspection: list attempts still awaiting reconciliation")
    args = parser.parse_args(argv)
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("refusing to bind a non-loopback host", file=sys.stderr)
        return 2
    try:
        port = args.port if args.port is not None else port_from_env()
        config = config_from_env()
    except (TokenError, DelegationError) as exc:
        print(f"admin gateway configuration error: {exc}", file=sys.stderr)
        return 2

    if args.reconcile:
        if not args.mark or not args.reason:
            print("--reconcile requires --mark and --reason", file=sys.stderr)
            return 2
        try:
            store = GatewayStore(_required(dict(os.environ), STATE_DB_ENV), initialize=False)
            attempt = store.reconcile(args.reconcile, outcome=args.mark, reason=args.reason)
        except (StoreError, DelegationError) as exc:
            print(f"reconciliation failed: {type(exc).__name__}", file=sys.stderr)
            return 2
        print(
            json.dumps(
                {"ref": attempt.ref, "outcome": attempt.outcome, "target": attempt.target, "locale": attempt.locale},
                sort_keys=True,
            )
        )
        return 0

    if args.unresolved:
        # The operator inspection path: an unresolved attempt blocks further fixture
        # writes, so the list is the gate an operator works through before signing again.
        try:
            store = GatewayStore(_required(dict(os.environ), STATE_DB_ENV), initialize=False)
            open_attempts = store.unresolved()
        except (StoreError, DelegationError) as exc:
            print(f"inspection failed: {type(exc).__name__}", file=sys.stderr)
            return 2
        print(json.dumps(
            [
                {"ref": attempt.ref, "actor": attempt.actor, "target": attempt.target,
                 "locale": attempt.locale, "created": attempt.created, "outcome": attempt.outcome}
                for attempt in open_attempts
            ],
            sort_keys=True,
        ))
        return 0

    # The delegate is built once and shared by the checker and the write handler.
    try:
        delegate = DelegatedAdmin(config)
        handler = write_handler_factory(delegate, dict(os.environ))
    except (TokenError, DelegationError, StoreError) as exc:
        print(f"admin gateway configuration error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    socket_path = (os.environ.get(WRITE_SOCKET_ENV) or "").strip()
    try:
        gid = _socket_gid(dict(os.environ))
        if socket_path:
            _prepare_socket(socket_path, gid)
    except DelegationError as exc:
        print(f"admin gateway configuration error: {exc}", file=sys.stderr)
        return 2

    if args.check:
        # Validate everything that can be validated before serving: store identity,
        # key fingerprint, config revision and one clock measurement. The socket is
        # reported by the live readiness route, not here.
        clock_ok = asyncio.run(handler.clock_gate.ensure())
        report = {
            "ready": clock_ok,
            "protocol": GATEWAY_PROTOCOL_VERSION,
            "schema": SCHEMA_VERSION,
            "store": bool(handler.store.store_id()),
            "clock": clock_ok,
            "check_port": port,
            "admin_path": config.admin_path,
        }
        print(json.dumps(report, sort_keys=True))
        return 0 if report["ready"] and report["store"] else 2

    import uvicorn

    async def readiness() -> dict:
        await handler.clock_gate.ensure()
        return _readiness_report(handler, socket_path)

    uvicorn_config = uvicorn.Config(build_app(delegate, readiness), host=args.host, port=port, log_level="warning")

    async def serve() -> None:
        # Recheck the clock at startup: missing, stale or excessive evidence is
        # logged here and disables writes until a measurement succeeds.
        if not await handler.clock_gate.ensure():
            print(f"keycloak-mcp-admin-gateway: clock evidence unavailable ({handler.clock_gate.last_error}); writes disabled", file=sys.stderr)
        uvicorn_server = uvicorn.Server(uvicorn_config)
        tasks = [asyncio.create_task(uvicorn_server.serve(), name="checker")]
        if socket_path:
            tasks.append(asyncio.create_task(_serve_unix(handler, socket_path, gid), name="writer"))
        try:
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_EXCEPTION)
            for task in done:
                if task.exception() is not None:
                    raise task.exception()
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
        finally:
            uvicorn_server.should_exit = True
            await delegate.aclose()
            await handler.aclose()
            if socket_path:
                with contextlib.suppress(OSError):
                    os.unlink(socket_path)

    print(f"keycloak-mcp-admin-gateway: http 127.0.0.1:{port}{ADMIN_CHECK_PATH}", file=sys.stderr)
    if socket_path:
        print(f"keycloak-mcp-admin-gateway: unix {socket_path} {ADMIN_WRITE_PATH}", file=sys.stderr)
    asyncio.run(serve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
