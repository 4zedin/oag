# Open Action Governance (OAG)

> **FABLE-Style Engineering Operating System** — A deterministic authorization gateway for AI-driven actions.

## Overview

OAG (Open Action Governance) is an open-source authorization framework that separates **intelligence** (AI decision-making) from **authorization** (policy enforcement). It provides a deterministic Policy Engine that evaluates whether an action should be allowed, denied, or requires human approval — without any AI model making authorization decisions directly.

## Core Principles

| Principle | Description |
|-----------|-------------|
| **Separation of Intelligence & Authorization** | AI proposes, Policy Engine decides |
| **Deterministic Policy Engine** | Same input → same decision, always |
| **Least Privilege** | Minimal permissions by default |
| **Multi-tenant Isolation** | Strict tenant boundaries |
| **Operation-bound Approval** | Approval tied to exact operation |
| **Versioned Canonicalization** | Immutable, versioned policy definitions |
| **Bounded & Temporary Authorization** | Time-scoped, single-use grants |
| **Atomic Consumption** | Grants consumed atomically |
| **Idempotency** | Safe retries without side effects |
| **Pre-execution Revalidation** | Fresh evaluation before execution |
| **Audit Ledger** | Immutable decision log |
| **Fail-Closed** | Default deny on any failure |
| **Kill Switches** | Emergency stop capabilities |
| **Explicit UNKNOWN Handling** | No implicit allow on uncertainty |

## Architecture

```
┌─────────────────┐     ┌──────────────────┐     ┌─────────────────┐
│   AI Agent      │────▶│  Policy Engine   │────▶│  Execution      │
│   (Proposer)    │     │  (Deterministic) │     │  (Simulated)    │
└─────────────────┘     └──────────────────┘     └─────────────────┘
                              │
                              ▼
                       ┌──────────────────┐
                       │  Audit Ledger    │
                       │  (Immutable)     │
                       └──────────────────┘
```

## Project Structure

```
oag/
├── src/                    # Source code
│   ├── policy-engine/      # Core policy evaluation
│   ├── authorization/      # Authorization gateway
│   ├── ledger/             # Audit ledger
│   ├── canonicalization/   # Versioned canonicalization
│   └── types/              # Shared type definitions
├── tests/                  # Test suites
│   ├── unit/               # Unit tests
│   ├── integration/        # Integration tests
│   └── contract/           # Contract tests
├── docs/                   # Documentation
├── adr/                    # Architecture Decision Records
├── config/                 # Configuration files
├── scripts/                # Build/deploy scripts
└── .github/workflows/      # CI/CD pipelines
```

## Getting Started

```bash
# Install dependencies
npm install

# Run tests
npm test

# Type check
npm run typecheck

# Lint
npm run lint

# Build
npm run build
```

## MVP Scope

In the MVP, **execution remains simulated**. The Policy Engine evaluates and returns decisions (ALLOW/DENY/REQUIRES_APPROVAL/UNKNOWN), but no actual side effects are executed. This ensures safety during development and testing.

## License

[Apache 2.0](LICENSE) — Open source, independent of proprietary projects.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development guidelines following the FABLE-Style Engineering Operating System.