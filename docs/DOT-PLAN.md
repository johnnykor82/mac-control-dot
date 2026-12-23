# Mac Control Dot: scope and acceptance

Base: `ba8e5d929bfed20635950e74c9e407f98e3357bc`. Separate local branch; no changes to upstream or installed products. `contracts/dot-baseline.json` pins all 143 runtime FastMCP tools, exact schemas/effects and nested signatures. 46 remove; 97 retain. Nested: 112 → 73. The only necessary signature change is removal of the browser-coupled option on `self_update_start` (retain independent update). Keep legacy chat-marker validation for audit correlation, not orchestration.

## Test plan
1. Exact registry and nested parity, preserved schemas/annotations, rejected removed calls, absent provider component in install manifest.
2. Test authenticated/full/stdio/preview modes; custom help, rejected removed calls; compare schema and annotations to baseline.
3. Run inherited independent regression tests, preserve original baselines in Git. Update mixed tests for intentionally removed features, report removal-only suites excluded.
4. Install plan, deterministic package, fail-closed product updates and separate identities (root, ownership marker, launchd, port, public namespace, GUI bundle, socket, CLI aliases, PTY namespace). Preserve owner-approved OAuth, audit masking, GUI TCC, local security policies. Do not copy existing personal credentials or private guidance.
5. macOS acceptance (separate lab, NOT executed on Linux): build/sign/verify universal GUI RC, fresh install with test account, coexistence with old Mac Control, inspect old files/processes/routes before/after, run authenticated remote/OAuth and native GUI/SSH/PTY/filesystem/Git/MCP/audit cases, rollback and uninstall only new release, verify old installation unchanged.

No external API or new agent relay. The owner retains their existing Dot guidance; no personal prompt is included in source. No publication or installation authorized here.
