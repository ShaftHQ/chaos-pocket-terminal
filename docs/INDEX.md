# Chaos Pocket Terminal — Documentation Index

L1 navigation hub ([AGENTS.md](../AGENTS.md) holds L0 rules).

## Core & ADRs

- [AGENTS.md](../AGENTS.md) — Canonical L0 contract.
- [ARCHITECTURE.md](../ARCHITECTURE.md) — Topology, naming bridge, 4-gate flow.
- [README.md](../README.md) — Overview, proofs, manual setup.
- [SECURITY.md](../SECURITY.md) — STRIDE, CWE/ASVS/MASVS, rotation.
- [GLOSSARY.md](../GLOSSARY.md) — Crypto, PTY, L0/L1/L2, UI terms.
- [llms.txt](../llms.txt) — `llmstxt.org` discovery sitemap.
- [AGENTIC-SETUP-PROMPT.md](setup/AGENTIC-SETUP-PROMPT.md) — Setup prompt.
- [ADR-001](ADR-001-defense-in-depth-mtls-and-mac-binding.md) — Seal, L2 MAC, mTLS 1.3, E2EE.
- [ADR-002](ADR-002-google-oidc-pkce-native-auth.md) — OIDC PKCE S256 & JWKS.
- [ADR-003](ADR-003-posix-pty-and-tmux-live-multiplexer.md) — PTY, `tmux`, 2 MiB replay.
- [CONFIGURABLE-PAIRING-PLAN.md](CONFIGURABLE-PAIRING-PLAN.md) — External `0600` config plan.

## Governance & Retrospectives

- [canonical-facts.json](governance/canonical-facts.json) — Canonical constants & gates.
- [always-loaded-budget.json](governance/always-loaded-budget.json) — L0/L1 budgets.
- [ACTIVE_INVARIANTS.md](retrospectives/ACTIVE_INVARIANTS.md) — Active invariants.
- [ledger.jsonl](retrospectives/ledger.jsonl) — JSONL retrospective ledger.

## Scripts & Workflows

- Setup: [rog_phone_fingerprint.py](../scripts/rog_phone_fingerprint.py),
  [provision_and_lock.py](../scripts/provision_and_lock.py),
  [install_autostart.py](../scripts/install_autostart.py),
  [test_provisioning_parity.py](../scripts/test_provisioning_parity.py),
  [desktop-terminal-hook.sh](../scripts/desktop-terminal-hook.sh).
- Gates: [ci_governance_gate.py](../scripts/ci_governance_gate.py),
  [test_ci_governance_gate.py](../scripts/test_ci_governance_gate.py),
  [retro_ledger.py](../scripts/retro_ledger.py),
  [test_retro_ledger.py](../scripts/test_retro_ledger.py),
  [publish_surefire_metrics.py](../scripts/publish_surefire_metrics.py).
- CI/CD: [ci.yml](../.github/workflows/ci.yml),
  [security-audit.yml](../.github/workflows/security-audit.yml),
  [release.yml](../.github/workflows/release.yml).

## Brand Assets (`docs/brand/`)

- [lockup-dark.svg](brand/lockup-dark.svg), [lockup-light.svg](brand/lockup-light.svg),
  [symbol-primary.svg](brand/symbol-primary.svg), [symbol-dark.svg](brand/symbol-dark.svg),
  [symbol-light.svg](brand/symbol-light.svg), [favicon.svg](brand/favicon.svg),
  [favicon-dark.svg](brand/favicon-dark.svg).
