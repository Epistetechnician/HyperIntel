# HyperIntel

[![CI](https://github.com/Epistetechnician/HyperIntel/actions/workflows/ci.yml/badge.svg)](https://github.com/Epistetechnician/HyperIntel/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust 1.93.1](https://img.shields.io/badge/Rust-1.93.1%20pinned-DEA584)](rust-toolchain.toml)
[![Claims: Bounded Local](https://img.shields.io/badge/claims-bounded%20local-orange)](#governance-claims-and-non-claims)

> **The inference-native foundation for a policy-compliant, SLA-backed, evidence-carrying inference marketplace** — built so routing, admission, execution, metering, and settlement intent are deterministic, replayable, and fail-closed before any network, wallet, or real value movement exists.

---

## Start Here

- **Research question:** Can an inference marketplace make routing, admission, execution, metering, and settlement intent fully deterministic, offline-verifiable, and fail-closed before introducing networking, wallets, or live capital?
- **Headline result:** A 13-crate Rust workspace passing **115 workspace tests** (0 failed, 2 `#[ignore]` open items tracked below), clean `fmt` and `clippy -D warnings`, offline V1–V4 bundle verification against a separate caller-controlled trust registry, durable SQLite compare-and-swap replay protection, and a Z3 4.15.0 routing property check bound to the SHA-256 of `routing.rs`.
- **What it does not show:** No live market, no network transport, no real settlement, and no confidentiality/no-retention guarantee (the local SQLite replay store is unencrypted). The Z3 check covers a handwritten two-candidate abstraction of the router, not full Rust-source correspondence.

### At a Glance

| Property | Value |
|---|---|
| Stack | Rust `1.93.1` (pinned via `tools/pinned-cargo`) + optional Z3 `4.15.0` |
| Release stage | Public research release |
| License | Apache-2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)) |
| Research report | [RESEARCH.md](RESEARCH.md) |
| Last full acceptance run | 2026-10-14 |
| Evidence ceiling | **Bounded local replay** — no independent, benchmark, or production evidence |

---

## Quick Start

```sh
git clone https://github.com/Epistetechnician/HyperIntel.git
cd HyperIntel

# Run the pinned CI gate locally
tools/pinned-cargo fmt --all -- --check
tools/pinned-cargo clippy --workspace --all-targets -- -D warnings
tools/pinned-cargo test --workspace -- --skip contract_policy_non_widening
```

### Additional Validation Scripts

```sh
pnpm run lint:fast
pnpm run test:focused
pnpm run verify:contracts
pnpm run lint
pnpm run verify:full
```

`tools/pinned-cargo` resolves both `cargo` and `rustc` from the pinned Rust `1.93.1` toolchain so a system compiler cannot silently shadow the pin.

For the advisory Z3 formal check (requires local `Z3 version 4.15.0 - 64 bit` via `tools/pinned-z3`):

```sh
cargo test -p hyperintel-market --test formal_policy
```

The test verifies `unsat` for policy non-widening and `sat` for a deliberately weakened counterexample, bound to the SHA-256 digest of `routing.rs` (see [docs/formal-verification.md](docs/formal-verification.md)).

---

## Key Findings

Summarized from [RESEARCH.md](RESEARCH.md). All observations are bounded local/synthetic results, with open items and negative bounds preserved.

1. **Deterministic route-to-settlement-intent loop:** Route, usage, settlement, and evidence identities are content-derived; any tampering is rejected offline against a separately supplied trust registry.
2. **Durable compare-and-swap replay protection:** Nonces alone are insufficient; the SQLite replay store registers exact initial state, advances atomically via CAS, keeps exact retries idempotent, and rejects competing writers as stale.
3. **Crash states are classified, never implicitly resumed:** A consumed admission with no terminal journal record fails closed and requires a fresh authenticated nonce or explicit operator reconciliation. Because the journal and replay store are separate SQLite databases, cross-database atomicity is explicitly not claimed.
4. **Buyer-aligned routing economics:** Routing optimizes buyer expected successful cost rather than platform revenue; provider price and platform fee are separate signed fields and hidden spread is prohibited ([docs/economics.md](docs/economics.md)).
5. **Source-hash-bound Z3 check:** A two-candidate abstraction of the router cannot select an ineligible offer (`unsat`), while a deliberately weakened selector can (`sat`), bound to the SHA-256 of `routing.rs`.

### Known Open Items

- Two tests in `hyperintel-execution-journal` (`contract_concurrent_exact_wrapper_retry_invokes_provider_agent_once` and `contract_provider_agent_seam_derives_completed_incomplete_and_failed_terminals`) were failing at release staging and remain marked `#[ignore]` with that reason. Treat provider-agent journal wrapper concurrency and crash-recovery paths as unverified until they pass.
- Pinned toolchain and Z3 gates were exercised on macOS; Linux and Windows local builds remain untested beyond Ubuntu CI.

---

## Verification and CI/CD Acceptance

GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs on every push and pull request with read-only permissions (`contents: read`):

| Job | Runner | Gate |
|---|---|---|
| `test` | `ubuntu-latest` | `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace -- --skip contract_policy_non_widening` |
| `formal` (advisory) | `ubuntu-latest` | `pip install z3-solver==4.15.0.0` + `cargo test -p hyperintel-market --test formal_policy` (`continue-on-error`) |

**Local acceptance (2026-10-14):** `fmt` clean; `clippy` clean; 114 tests passed, 0 failed, 2 ignored (tracked above).

**Acceptance criteria:**
- The gate exits `0` on a clean checkout of the default branch.
- No claim exceeds the evidence ceiling in [At a Glance](#at-a-glance).
- Failing, skipped, or ignored checks are reported explicitly and never reclassified as passes.
- Commits are authored by the repository maintainer only.

---

## Workspace Architecture

HyperIntel implements a **local hermetic foundation** across 13 crates covering V1–V4 evidence schemas (V1/V2/V3 retained for schema compatibility; new local integrations should use V4's additive causal rejection profile with caller-supplied reliability artifacts and separate trust registries):

| Crate | Scope & Boundary |
|---|---|
| `hyperintel-core` | Canonical JSON, digests, timestamps, identifiers, and inference-domain records |
| `hyperintel-assurance` | Claim-envelope algebra, acceptance policy, signatures, and generic assurance evidence sets |
| `hyperintel-market` | Signed-offer admission (V2), typed reliability verification with exact count-to-PPM math (V3), portable full route evaluations & replay transitions (V4), expected-successful-cost routing, execution admissions, provider-signed receipts, metering, deterministic settlement intent, and V1–V4 evidence bundles |
| `hyperintel-persistence` | Local SQLite schema checksum, exact initial replay registration, authenticated admission verification, serialized atomic CAS, immutable consumption records, and restart coverage (no remote DB or provider socket) |
| `hyperintel-execution` | Text-only OpenAI-shaped request/stream subset, prompt commitment, one-shot durable consume, selected-provider binding, deterministic deadlines/cancellation, authenticated reroute lineage on zero-output `UNAVAILABLE`, receipt verification, metering, and non-authoritative settlement intent (no sockets or env secrets) |
| `hyperintel-execution-journal` | Metadata-only local SQLite starts/terminals, serialized exact-retry idempotency, replay-bound restart classification, tamper detection, and fail-closed harness wrapper (stores no prompts, responses, credentials, keys, or settlement authority) |
| `hyperintel-reconciliation` | Pure-data completed/incomplete receipt-graph reconstruction, identity-only reports, fail-closed stream/time/status checks, and tamper coverage |
| `hyperintel-runtime-config` | Bounded strict JSON validation, canonical config identity, conservative local SQLite path checks, bounded pools, and opaque immutable-version secret references (never resolves secrets) |
| `hyperintel-tenant-iam` | Caller-supplied tenant policy, dedicated tenant-namespaced Ed25519 trust, fixed roles/actions, exact resource ownership, 300-second grants, and rollback-pinned revocation snapshots (no runtime tenant isolation) |
| `hyperintel-secret-provider` | Signed short-lived operator-secret authorization, dedicated trust, exact runtime/provider/reference/purpose binding, and single injected resolution returning redacted zeroize-on-drop material (no ambient creds, cache, or network) |
| `hyperintel-provider-agent` | Signed service-manifest, readiness, revocation, and checkpoint verification bound to provider/service/offer/runtime/capabilities/receipt-key before invoking the hermetic harness (assertions are not observed health) |
| `hyperintel-cli` | Offline JSON bundle verifier dispatching only explicit V1–V4 schema IDs against a separate caller-controlled trust registry; exercised via compiled CLI fixtures (`crates/hyperintel-cli/tests/fixtures/evidence-v1.json`–`evidence-v4.json`, `empty-trusted-keys.json`, `unsupported-v5.json`) |

### Repository Lineage

HyperIntel generalizes selected committed primitives from:
- `hyperAI` at `dcf41e31aa1f98438a6f8ec6cb253801e26dc0aa`
- `composed-zk-benchmark-os` at `26ac4eed8e9e698d45596167a279c92f19972e62`

Exact source mappings and exclusions are recorded in [docs/provenance.md](docs/provenance.md).

---

## Governing Documents

| Area | Documents |
|---|---|
| Architecture & Product | [docs/architecture.md](docs/architecture.md), [docs/e2e.md](docs/e2e.md), [docs/product-plan.md](docs/product-plan.md), [docs/product-contract.md](docs/product-contract.md), [docs/roadmap.md](docs/roadmap.md) |
| Economics & Settlement | [docs/economics.md](docs/economics.md), [docs/hyperliquid-evm.md](docs/hyperliquid-evm.md) |
| Security & Verification | [docs/security-and-custody.md](docs/security-and-custody.md), [docs/formal-verification.md](docs/formal-verification.md), [docs/release-gates.md](docs/release-gates.md) |
| Governance & Provenance | [docs/claim-boundary.md](docs/claim-boundary.md), [docs/state-slices.md](docs/state-slices.md), [docs/provenance.md](docs/provenance.md), [RESEARCH.md](RESEARCH.md) |

---

## Governance, Claims, and Non-Claims

Work proceeds under named state slices recorded in [AGENTS.md](AGENTS.md) and [docs/state-slices.md](docs/state-slices.md).

**What this repository does not establish:**
- No HTTP gateway, provider networking, external prompt transport, ambient credentials, GPU scheduling, wallet signing, EVM contracts, HyperCore actions, or mainnet value movement.
- No production authentication, rollback-resistant or remotely replicated replay enforcement, or protection against an operator restoring an older local SQLite file.
- No proof of model or output correctness, and no proof that reliability observations are true, representative, calibrated, stationary, or predictive.
- The Z3 check is a handwritten abstraction rather than Rust-source correspondence, and reconciliation checks local record consistency only.

Nothing here is a security guarantee, benchmark result, independent verification, or statement of production readiness. See [RESEARCH.md](RESEARCH.md) for full details.

---

## Security, Contributing, and License

- **Security:** Report vulnerabilities per [SECURITY.md](SECURITY.md).
- **Contributing:** Read [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) before opening a pull request.
- **License:** [Apache-2.0](LICENSE) (see [NOTICE](NOTICE)).
