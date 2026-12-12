# Security model

The showcase runs on one trusted Docker host with a synthetic Keycloak realm.
Its security question is whether a particular user, with a particular desktop
grant, may perform one operation through an authenticated MCP workload.
A Cedar permit authorizes dispatch. Keycloak still decides whether to serve
the resulting Admin request. [Delegated demo](MCP-DELEGATION.md) ·
[Threat model and verification evidence](THREAT-MODEL.md) ·
[Security design decisions](decisions/README.md)

## Which profile demonstrates which property?

| Profile | Caller and workload authentication | Operations |
| --- | --- | --- |
| Delegated Docker, Keycloak 26.8.2 | User signs in with PKCE. The MCP workload uses a SPIRE-issued JWT-SVID for each exchange. | Selected user/client reads and one approved fixture-locale write through the private Admin gateway. |
| Interactive Docker, 26.8.2 | Same user sign-in and role-scoped grants. | Discovery and Cedar decisions for the desktop user. Admin dispatch is disabled. |
| Headless Docker, 26.8.2 | A registered workload obtains a JWT-SVID and authenticates to Keycloak. | Read-only extension inventory. |

## Delegated Docker trust boundaries

| Decision | Enforcement |
| --- | --- |
| Who is the user? | Keycloak authenticates the user. The pre-registered Codex public client uses authorization code, S256 PKCE and an exact loopback callback. MCP validates the access token's signature, issuer, audience, authorized client, lifetime and subject. |
| Which tools can the user call? | Keycloak filters optional scopes by user entitlement. MCP requires the selected scope, the verified role and the configured tool. Cedar evaluates an issuer-and-subject user principal, tool and realm. An empty grant exposes zero interactive tools. |
| Which process can authenticate for exchange? | SPIRE attests the node through X.509 proof of possession. Workload registration checks a Unix UID and the digest of the executable that calls the Workload API. Each capability gets its own SPIFFE ID and Keycloak client. The same MCP workload holds these capabilities. |
| Which token reaches Admin REST? | MCP exchanges the desktop token with a fresh JWT-SVID. It validates the result's signature, human subject, exact Admin audience, requesting client, scopes, role ceiling and maximum 60-second lifetime. It sends only this distinct bearer to the private gateway. |
| Where can that token be used? | The public edge denies Admin routes. The private gateway asks a checker in the edge's own namespace — unreachable from the MCP namespace, which sees only its fixed-target relay to the edge — to verify the token against the HTTP method, normalized route and query. Keycloak applies backend permissions. MCP limits projected read fields; the gateway constructs the fixture update from the verified approval and its own configuration. |
| Who approves a write? | A separate operator signs the actor, realm, action, tool, fixture and locale. The signer holds the private key and refuses to sign without fresh clock-sync evidence. MCP verifies the Ed25519 signature; the gateway's durable store consumes the approval ID and records the attempt before any upstream send. One approval permits one attempt and expires after 90 seconds; an unresolved attempt blocks the fixture until reconciled. |

The shipped Cedar policy defaults to deny. The enforcement point also denies on
evaluation diagnostics, a PDP failure or deadline, and a failed write to a
configured audit log. The delegated profile persists redacted decisions in its
approval-state volume and replay/attempt state in the gateway's private store
volume. The headless profile does not configure a decision log.
[Authorization](AUTHZ.md) · [Policy enforcement code](../mcp/pep.py)

## What the demo trusts

- **Host and operators.** Docker administrators, the identity bridge, Keycloak,
  SPIRE, the edge and the MCP process are trusted. The edge terminates TLS and
  forwards to Keycloak over HTTP on its internal network. The route verifier
  and the approved-write construction rely on the separate gateway process. The demo does not
  isolate mutually hostile tenants on a shared host.
- **Bearer lifetime.** Access tokens and JWT-SVIDs can be reused within their
  validity windows by a holder. Local JWT verification allows an issued access
  token to outlive a role change or logout. The demo issues 40-second JWT-SVIDs
  and configures a 120-second realm access-token lifetime. Approval IDs provide
  single-use enforcement specifically for writes.
- **Installation state.** The installer creates local trust anchors, node keys,
  database credentials and fixture passwords. Restrict access to Docker and
  volume backups. Restore the database, keys and replay state together; a
  restored signer key and gateway store must remain paired. Wait
  for outstanding approvals to expire after a rollback. An existing revision 3
  installation must complete the offline [migration](runbooks/migrate-approval-gateway.md)
  before it serves again. Remove exported fixture
  credentials and local CA trust when retiring the demo. [Docker lifecycle](DOCKER.md)
## Operational roadmap

1. **Audit retention.** Export redacted decisions to a restricted,
   append-only sink. Define access and retention, then test records for
   redaction, delivery failure, and the configured fail-closed behaviour.
2. **Signing-key and trust-bundle rollover.** Rehearse overlapping keys and
   bundle refresh between SPIRE and Keycloak. Verify both keys during the
   overlap and rejection of the retired key after cutover.
3. **Multi-host deployment and recovery.** Move approval consumption to a
   shared atomic store and coordinate issuer, signer, and replay recovery.
   Test failover and confirm that two replicas racing the same approval
   produce exactly one successful consumption.

## Historical research

The read-only archive preserves the Keycloak 26.8.1 lab, including script-issued
SVIDs, dynamic CIMD, caller-token passthrough, and the optional extension tools.
[Archived threat assumptions](https://github.com/gaelnite/keycloak-mcp-security-demo/blob/archive/legacy-podman-26.8.1/docs/SECURITY.md)

## Verification

The unit suite exercises JWT validation, scope and role checks, Cedar decisions,
path handling and approval replay. CI also starts each Docker profile and checks
its live contract. The delegated gate changes and restores the synthetic fixture
and checks replay and attempt state across gateway restarts. [Contribution checks](../CONTRIBUTING.md) ·
[Docker CI](../.github/workflows/docker-demo.yml) · [Reporting](../SECURITY.md)
