# PR #19 Admin gateway remediation plan

Reviewed [PR #19](https://github.com/gaelnite/keycloak-mcp-security-demo/pull/19) at `bd11d0004400959003ddc690b1a393b1dc794840` against merge base `2a8b02a9a8aa64e7356a33061687f9e8c564a1b2`. The topology and checker code are unchanged from `9fefa96`, the head used for the original graph review.

## 1. Objective

Make the delegated Admin route check independent of MCP at runtime, support existing installations, and restore the required CI gate.

## 2. Current behaviour

- [verified, resolved] Both Python jobs failed at `9fefa96` because the new test passed a deleted `TokenClaims` argument. At `bd11d00`, the corrected [test](../../tests/test_admin_gateway.py#L228) asserts denial, zero HTTP and SVID calls, and cleans up the delegate. Both required gates passed. [Python CI](https://github.com/gaelnite/keycloak-mcp-security-demo/actions/runs/46219654537) · [Docker CI](https://github.com/gaelnite/keycloak-mcp-security-demo/actions/runs/46219654544)
- [verified, merge blocker] [MCP](../../deploy/docker/compose.yaml#L183) and [the checker](../../deploy/docker/compose.delegated.yaml#L15) share the edge network namespace. The [live probe](../../scripts/verify-delegation.py#L49) reaches the checker from inside MCP. Nginx trusts the result from a TCP listener in that shared namespace. The edge is also attached to Keycloak's identity network.
- [verified, merge blocker] [Bootstrap](../../deploy/docker/bootstrap.py#L370) verifies file presence and returns for a matching existing project. [The new upstream](../../deploy/docker/private-admin.conf#L25) is rendered only on a clean install. An existing delegated project can retain the old checker address after the MCP route is removed.

## 3. Architecture

Keep nginx responsible for snapshotting method, normalized path and query and forwarding the original request. Keep the checker responsible for the route and bearer decision. Put the edge, checker and Keycloak upstream on the trusted side of the network boundary. Give delegated MCP access only to the required edge listeners.

## 4. GitNexus findings

[graph, original head] The index maps `check()` to the ASGI handler. The compare reports 16 files, 79 changed symbols, 31 affected processes and critical aggregate risk. The network findings come from Compose, nginx and live CI evidence.

## 5. Statement-level findings

[verified] The control slice in [`check()`](../../mcp/admin_gateway.py#L48) shows that route resolution gates bearer verification. The success path returns 204 after verification. [`exchange()`](../../mcp/delegation.py#L328) rejects a checker config before SVID retrieval or the token endpoint call. The taint query returned zero findings at the checker anchor. Network topology and listener identity are outside that result.

## 6. Proposed changes

1. Complete at `bd11d00`. The corrected exchange-denial test verifies the early rejection and cleans up the HTTP client.
2. Move delegated MCP to a dedicated internal application network. Keep the checker on trusted edge loopback or an edge-only Unix socket. Connect the edge to both application and identity networks. Expose the private Admin TLS listener only on the application side. Keep the checker and raw Keycloak upstream outside the MCP network. Keep the Python URLs, CA pinning and hostname checks. Use the fixed TCP forwarding routes in §12 to separate dial addresses from URL and TLS identities. Keep the [MCP listener](../../mcp/server.py#L620) on loopback and forward edge ingress to it through the application network.
3. Version the generated edge configuration. Under the bootstrap lock, migrate the matching delegated installation by atomically replacing only the derived nginx config and advancing its revision after success. Use the installed certificate and state. Ensure edge startup consumes the migrated config before the new MCP/checker topology serves traffic. Reject unrecognized installations with a clear recovery message.
4. Replace the current topology probe with acceptance checks for network reachability, check denial, downstream effect and recovery. Correct the threat model and verification documentation to match the boundaries the tests establish.

## 7. Implementation sequence

The fixture correction has landed on the PR branch. Implement the network and listener changes together with the bootstrap migration. Update the live verifier and documentation. Run the complete CI matrix before merge review.

## 8. Test strategy

- Run `python -m unittest tests.test_admin_gateway -v`, then `python -m unittest discover -s tests -t . -v` and `ruff check mcp tests` with the CI dependencies. Require Python 3.14 and 3.15 and the Cedar job to pass.
- Validate all three Compose variants with `docker compose config --quiet`. Run the CI Docker smoke matrix. In delegated Docker, exercise the verifier from the appropriate trust zones. Verify that the edge can reach the checker and MCP cannot reach the checker or raw Keycloak. Verify that required TLS, OIDC, SPIFFE exchange, projected reads, approved fixture writes and replay protection work. Verify public Admin denial. Cover both TLS routes from the isolated MCP namespace, repeat on a custom demo port, and check that relay and edge recreation restore connectivity.
- Test checker unavailability through the private gateway and assert an explicit upstream failure and no Admin forwarding. After restart, assert projected user data. The existing recovery check accepts any HTTP 200, which can also carry an MCP tool error.
- Start a delegated installation at the PR base, upgrade with the same project and volumes, and verify the new listener and successful delegated reads. Repeat bootstrap to prove idempotence. Check that trust material, database contents and approval replay state survive.

## 9. Risk and impact

The network change affects how delegated MCP reaches the edge and how the edge reaches MCP. Check DNS and TLS identity across container recreation. Keep headless and interactive behavior covered by their existing smoke jobs. The checker still trusts signed bearer claims and constrains method, path and query. The locale body and approval workflow remain inside MCP's trust boundary for this change.

## 10. Files expected to change

- Compose overlays, the edge and private Admin nginx templates, and bootstrap for wiring and migration.
- The Admin gateway tests and live verifier. Run the operator delegation probe in the application namespace so it exercises the same private TLS route. Keep the Python endpoint values.
- Gateway decision, threat model and delegated verification documentation.

## 11. Implementation context

```yaml
implementation_context:
  task_summary: Restore the PR gate and isolate the delegated Admin authorization boundary.
  acceptance_criteria: [Green CI, isolated checker and upstream, clean and existing installs verified]
  files_to_modify: [deploy/docker/compose.delegated.yaml, deploy/docker/private-admin.conf,
    deploy/docker/bootstrap.py, tests/test_admin_gateway.py, scripts/verify-delegation.py]
  tests: [Exchange denial before side effects, checker outage and recovery, network isolation, idempotent upgrade]
  verification_commands: ['python -m unittest discover -s tests -t . -v',
    'ruff check mcp tests', 'docker compose config --quiet',
    'python scripts/verify-delegation.py --project <isolated-test-project> --port <port>']
  assumptions: [Preserve the canonical issuer, resource and token audience]
  open_questions: []
  avoid: [Fallback to the old MCP check route, rotating persisted trust or approval state during migration]
  evidence_provenance: {
    "schema_version": 2,
    "head_commit": "bd11d0004400959003ddc690b1a393b1dc794840",
    "generated_plan_path": "docs/plans/2026-11-29-gitnexus-plan-pr19-admin-gateway-remediation.md",
    "global_dirty_digest": {
      "algorithm": "sha256",
      "canonicalization": "gitnexus-evidence-provenance-v2 NUL-framed UTF-8 records",
      "value": "f299e8546a087798b6e45c6b89410affb0d16ca93316b29279d0acf1920977c8"
    },
    "cited_path_manifest": [
      {"path": "deploy/docker/bootstrap.py",
       "object_kind": {"head": "regular", "index": "regular", "worktree": "regular", "untracked": "absent"},
       "state": "clean", "rename_from": null, "rename_to": null,
       "head_digest": "sha256:4f02af4446838cc941515628ee222d2d70f372dbb308941f841f107b053eef0b", "index_digest": "sha256:4f02af4446838cc941515628ee222d2d70f372dbb308941f841f107b053eef0b",
       "worktree_digest": "sha256:4f02af4446838cc941515628ee222d2d70f372dbb308941f841f107b053eef0b", "untracked_digest": "absent"},
      {"path": "deploy/docker/compose.delegated.yaml",
       "object_kind": {"head": "regular", "index": "regular", "worktree": "regular", "untracked": "absent"},
       "state": "clean", "rename_from": null, "rename_to": null,
       "head_digest": "sha256:a483c907b0e8fc03fe6fcce3848b3dfcd7776c3e7c896ddc08223f70a4ec2d67", "index_digest": "sha256:a483c907b0e8fc03fe6fcce3848b3dfcd7776c3e7c896ddc08223f70a4ec2d67",
       "worktree_digest": "sha256:a483c907b0e8fc03fe6fcce3848b3dfcd7776c3e7c896ddc08223f70a4ec2d67", "untracked_digest": "absent"},
      {"path": "deploy/docker/compose.yaml",
       "object_kind": {"head": "regular", "index": "regular", "worktree": "regular", "untracked": "absent"},
       "state": "clean", "rename_from": null, "rename_to": null,
       "head_digest": "sha256:857a97fb6d3eb0706e2cad8a29fbc65550edc34d70d82f752cee463daa34c92b", "index_digest": "sha256:857a97fb6d3eb0706e2cad8a29fbc65550edc34d70d82f752cee463daa34c92b",
       "worktree_digest": "sha256:857a97fb6d3eb0706e2cad8a29fbc65550edc34d70d82f752cee463daa34c92b", "untracked_digest": "absent"},
      {"path": "deploy/docker/edge.conf",
       "object_kind": {"head": "regular", "index": "regular", "worktree": "regular", "untracked": "absent"},
       "state": "clean", "rename_from": null, "rename_to": null,
       "head_digest": "sha256:2d3879d40b10c82cae577d89481937ac73e34dfb53d31286eb1a20a292aa36d0", "index_digest": "sha256:2d3879d40b10c82cae577d89481937ac73e34dfb53d31286eb1a20a292aa36d0",
       "worktree_digest": "sha256:2d3879d40b10c82cae577d89481937ac73e34dfb53d31286eb1a20a292aa36d0", "untracked_digest": "absent"},
      {"path": "deploy/docker/private-admin.conf",
       "object_kind": {"head": "regular", "index": "regular", "worktree": "regular", "untracked": "absent"},
       "state": "clean", "rename_from": null, "rename_to": null,
       "head_digest": "sha256:4578b4a4c1e66dfd733cd57c3628a99e6cf15127dd8e34bf97cd7e8d6e29fc6e", "index_digest": "sha256:4578b4a4c1e66dfd733cd57c3628a99e6cf15127dd8e34bf97cd7e8d6e29fc6e",
       "worktree_digest": "sha256:4578b4a4c1e66dfd733cd57c3628a99e6cf15127dd8e34bf97cd7e8d6e29fc6e", "untracked_digest": "absent"},
      {"path": "mcp/admin_gateway.py",
       "object_kind": {"head": "regular", "index": "regular", "worktree": "regular", "untracked": "absent"},
       "state": "clean", "rename_from": null, "rename_to": null,
       "head_digest": "sha256:1b65390abc3a42327306c1ce4b646079e9284b28c182a7492cfe1486f5c89fc5", "index_digest": "sha256:1b65390abc3a42327306c1ce4b646079e9284b28c182a7492cfe1486f5c89fc5",
       "worktree_digest": "sha256:1b65390abc3a42327306c1ce4b646079e9284b28c182a7492cfe1486f5c89fc5", "untracked_digest": "absent"},
      {"path": "mcp/auth.py",
       "object_kind": {"head": "regular", "index": "regular", "worktree": "regular", "untracked": "absent"},
       "state": "clean", "rename_from": null, "rename_to": null,
       "head_digest": "sha256:e500fcfaf23876559671865ff0fd5d1d7f5bde48718b6f215700d780b79c57a1", "index_digest": "sha256:e500fcfaf23876559671865ff0fd5d1d7f5bde48718b6f215700d780b79c57a1",
       "worktree_digest": "sha256:e500fcfaf23876559671865ff0fd5d1d7f5bde48718b6f215700d780b79c57a1", "untracked_digest": "absent"},
      {"path": "mcp/delegation.py",
       "object_kind": {"head": "regular", "index": "regular", "worktree": "regular", "untracked": "absent"},
       "state": "clean", "rename_from": null, "rename_to": null,
       "head_digest": "sha256:fa5cd85d2f27a9ce502ab8bca47149079688e6dbde4295d171fb5fc32b41fde6", "index_digest": "sha256:fa5cd85d2f27a9ce502ab8bca47149079688e6dbde4295d171fb5fc32b41fde6",
       "worktree_digest": "sha256:fa5cd85d2f27a9ce502ab8bca47149079688e6dbde4295d171fb5fc32b41fde6", "untracked_digest": "absent"},
      {"path": "mcp/server.py",
       "object_kind": {"head": "regular", "index": "regular", "worktree": "regular", "untracked": "absent"},
       "state": "clean", "rename_from": null, "rename_to": null,
       "head_digest": "sha256:62b2e6d12e80de83c173bbe943e35aa9819fc830dace3280d4c6d849b294b9a0", "index_digest": "sha256:62b2e6d12e80de83c173bbe943e35aa9819fc830dace3280d4c6d849b294b9a0",
       "worktree_digest": "sha256:62b2e6d12e80de83c173bbe943e35aa9819fc830dace3280d4c6d849b294b9a0", "untracked_digest": "absent"},
      {"path": "scripts/verify-delegation.py",
       "object_kind": {"head": "regular", "index": "regular", "worktree": "regular", "untracked": "absent"},
       "state": "clean", "rename_from": null, "rename_to": null,
       "head_digest": "sha256:28fc7df20f6f6f57d0a0b974d7e52180214c2da01d552678e7491c14b3ef30e0", "index_digest": "sha256:28fc7df20f6f6f57d0a0b974d7e52180214c2da01d552678e7491c14b3ef30e0",
       "worktree_digest": "sha256:28fc7df20f6f6f57d0a0b974d7e52180214c2da01d552678e7491c14b3ef30e0", "untracked_digest": "absent"},
      {"path": "tests/test_admin_gateway.py",
       "object_kind": {"head": "regular", "index": "regular", "worktree": "regular", "untracked": "absent"},
       "state": "clean", "rename_from": null, "rename_to": null,
       "head_digest": "sha256:7e25298c556ed67c4f891bf6b9070f1475ad857e25e6becc85c8ea244a54775e", "index_digest": "sha256:7e25298c556ed67c4f891bf6b9070f1475ad857e25e6becc85c8ea244a54775e",
       "worktree_digest": "sha256:7e25298c556ed67c4f891bf6b9070f1475ad857e25e6becc85c8ea244a54775e", "untracked_digest": "absent"}
    ]
  }
```

## 12. Assumptions and open questions

**Endpoint decision.** Use the Compose service name `edge` as the TCP destination on the dedicated application network, with the network's subnet left auto-assigned — a pinned pool can collide with the host's docker address space (`invalid pool request`) and the boundary holds on network membership, not on fixed addresses. In the MCP namespace, a fixed-target TCP relay forwards `127.0.0.1:<demo-port>` to `edge:<demo-port>` and `127.0.0.1:8801` to `edge:8801`. The edge's private Admin listener is reachable only through that internal network (nothing else joins it and it is never host-published). Route edge ingress to MCP's loopback listener through the application network as the reverse leg. [Compose DNS](https://docs.docker.com/compose/how-tos/networking/) · [TCP forwarding](https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html)

Keep `https://localhost:<demo-port>` for the issuer/JWKS, token endpoint and MCP resource, and `https://localhost:8801` as the private Admin request origin. The relay preserves the HTTP Host and TLS hostname `localhost`, so the existing certificate and caller code continue to work. The Admin token audience remains derived from the canonical issuer and realm. The trade-off is an additional runtime service with fixed routes and a readiness check.

The plan treats MCP compromise as in scope for route enforcement. Body-level enforcement would require a separate design if the threat model is expanded to cover write integrity under MCP compromise.

## 13. Definition of done

Both required gates pass on the same revised PR head. The edge is the only route for delegated MCP to reach Admin REST, and only the trusted edge can consult the checker. A checker outage denies Admin traffic and recovery restores correct results. Upgraded installations meet the same checks as clean installs.
