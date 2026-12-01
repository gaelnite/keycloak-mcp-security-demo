# PR #21 merge blockers

**No-go** at `6783297b8104be8d1ce3f0d6def4cdb9eba2d3c1`. Both CI gates passed at this head. The review found a new privileged write through an MCP-writable volume, a wider private listener bind than intended, and a confirmed same-volume upgrade regression. [PR #21](https://github.com/gaelnite/keycloak-mcp-security-demo/pull/21) · [Checks](https://github.com/gaelnite/keycloak-mcp-security-demo/pull/21/checks)

## Objective and current behaviour (§1–3)

Keep Admin traffic constrained to edge loopback and the delegated application network. Preserve previously valid public ports and installation state across the upgrade.

## Findings and changes (§4–6)

1. **Privileged marker write.** Existing-install bootstrap calls `seed_volume_markers()` on the MCP-writable approval volume. GitNexus traces it to `write_file()`, which opens a predictable pathname with symlink-following semantics. Create the empty marker directly under an opened volume directory using exclusive, no-follow creation. Apply ownership and mode only through the newly created file descriptor. Handle existing entries without reopening them for writes. [Marker call](../../deploy/docker/bootstrap.py#L473) · [Existing file writer](../../deploy/docker/bootstrap.py#L310)
2. **Private listener scope.** The edge belongs to frontend, identity and application networks. The wildcard bind reaches all three. Keep edge loopback and bind the second listener specifically to the application interface. Use an explicit, stable interface identity or resolved application address and fail closed if it is missing. Preserve TLS authority `localhost:8801`. [Nginx bind](../../deploy/docker/private-admin.conf#L5) · [Edge networks](../../deploy/docker/compose.delegated.yaml#L67)
3. **Upgrade at port 8803.** The base accepts this demo port. The PR rejects it before it reaches migration. Keep `8803` as the internal reverse port by default and use `8804` when the stored demo port is `8803`. Render both nginx configs from the same selection and keep the stored public origin. [Port validation](../../deploy/docker/bootstrap.py#L66) · [Relay bind](../../deploy/docker/admin-relay.conf#L39)

## Sequence and verification (§7–8)

1. Fix marker creation and add tests for a fresh marker and a pre-existing entry. Confirm repeated bootstrap leaves unrelated volume data and its permissions intact.
2. Fix listener scope and reverse-port selection together. In delegated Docker, verify the private TLS route works through the relay and cannot be reached on the frontend and identity interfaces. Verify checker outage and recovery through the existing acceptance flow.
3. Start a delegated project at merge base `bd11d00` on demo port `8803`. Upgrade the same project and volumes, then run bootstrap again. Verify the original issuer and certificate, projected reads, and persisted approval replay state. Require the focused suite, both Python CI jobs and all Compose smoke checks to pass on the revised head.

## Implementation context (§11)

```yaml
implementation_context:
  task_summary: Fix the three merge blockers identified at 6783297.
  files_to_modify: [deploy/docker/bootstrap.py, deploy/docker/private-admin.conf,
    deploy/docker/compose.delegated.yaml, deploy/docker/admin-relay.conf, tests/test_admin_gateway.py]
  tests: [Safe marker creation, interface restricted Admin listener, same volume upgrade at port 8803]
  verification_commands: ['python -m unittest tests.test_admin_gateway -v',
    'python -m unittest discover -s tests -t . -v', 'docker compose config --quiet']
  avoid: [Changing the canonical origin, rotating installed state, publishing the Admin port]
  evidence_provenance: {
    "schema_version": 2,
    "head_commit": "6783297b8104be8d1ce3f0d6def4cdb9eba2d3c1",
    "generated_plan_path": "docs/plans/2026-11-29-gitnexus-plan-pr21-merge-blockers.md",
    "global_dirty_digest": {
      "algorithm": "sha256",
      "canonicalization": "gitnexus-evidence-provenance-v2 NUL-framed UTF-8 records",
      "value": "f1422fcea489363d2446c80fea6483c21a928da4ce4915bdf60b3bfc6389e311"
    },
    "cited_path_manifest": [
      {
        "path": "deploy/docker/admin-relay.conf",
        "object_kind": {"head": "regular", "index": "regular", "worktree": "regular", "untracked": "absent"},
        "state": "clean",
        "rename_from": null,
        "rename_to": null,
        "head_digest": "sha256:225999d40492114e3cfd349a0b2e58699359798b5e211cdf95f4f362f3fb9880",
        "index_digest": "sha256:225999d40492114e3cfd349a0b2e58699359798b5e211cdf95f4f362f3fb9880",
        "worktree_digest": "sha256:225999d40492114e3cfd349a0b2e58699359798b5e211cdf95f4f362f3fb9880",
        "untracked_digest": "absent"
      },
      {
        "path": "deploy/docker/bootstrap.py",
        "object_kind": {"head": "regular", "index": "regular", "worktree": "regular", "untracked": "absent"},
        "state": "clean",
        "rename_from": null,
        "rename_to": null,
        "head_digest": "sha256:b6da2a4655a2073d1232224935374b2098cf798653852bb5049309b00982af52",
        "index_digest": "sha256:b6da2a4655a2073d1232224935374b2098cf798653852bb5049309b00982af52",
        "worktree_digest": "sha256:b6da2a4655a2073d1232224935374b2098cf798653852bb5049309b00982af52",
        "untracked_digest": "absent"
      },
      {
        "path": "deploy/docker/compose.delegated.yaml",
        "object_kind": {"head": "regular", "index": "regular", "worktree": "regular", "untracked": "absent"},
        "state": "clean",
        "rename_from": null,
        "rename_to": null,
        "head_digest": "sha256:8e6f76bec4b1238eabb17d8727182f4de927e7d68cfe05c159cc4a0e76d66a54",
        "index_digest": "sha256:8e6f76bec4b1238eabb17d8727182f4de927e7d68cfe05c159cc4a0e76d66a54",
        "worktree_digest": "sha256:8e6f76bec4b1238eabb17d8727182f4de927e7d68cfe05c159cc4a0e76d66a54",
        "untracked_digest": "absent"
      },
      {
        "path": "deploy/docker/private-admin.conf",
        "object_kind": {"head": "regular", "index": "regular", "worktree": "regular", "untracked": "absent"},
        "state": "clean",
        "rename_from": null,
        "rename_to": null,
        "head_digest": "sha256:adae3079725ca6cb14de00c260dc94c928786595319f2e9a0217fb9e7fccf9f5",
        "index_digest": "sha256:adae3079725ca6cb14de00c260dc94c928786595319f2e9a0217fb9e7fccf9f5",
        "worktree_digest": "sha256:adae3079725ca6cb14de00c260dc94c928786595319f2e9a0217fb9e7fccf9f5",
        "untracked_digest": "absent"
      },
      {
        "path": "tests/test_admin_gateway.py",
        "object_kind": {"head": "regular", "index": "regular", "worktree": "regular", "untracked": "absent"},
        "state": "clean",
        "rename_from": null,
        "rename_to": null,
        "head_digest": "sha256:fb104aacfc73ff991d11bea6fd1468a8b68f6afaa461f59521ede797ddf38598",
        "index_digest": "sha256:fb104aacfc73ff991d11bea6fd1468a8b68f6afaa461f59521ede797ddf38598",
        "worktree_digest": "sha256:fb104aacfc73ff991d11bea6fd1468a8b68f6afaa461f59521ede797ddf38598",
        "untracked_digest": "absent"
      }
    ]
  }
```

## Deferred (§12)

Relay health-check hardening can follow separately.

## Merge gate (§13)

All three fixes are verified and the existing CI gates pass on the same revised PR head.
