# Contributing to OAG

Thank you for contributing to Open Action Governance (OAG)! This document outlines the development workflow following the **FABLE-Style Engineering Operating System**.

## Development Principles

We follow the OAG Engineering Operating System (see `CLAUDE.md` or `RTK.md`):

1. **Correctness First** — Functional correctness > speed
2. **Security Always** — Fail-closed, deterministic, auditable
3. **Architectural Integrity** — No shortcuts that compromise design
4. **Verifiable Changes** — Every change must be tested and reviewed

## Getting Started

```bash
# Clone and install
git clone https://github.com/4zedin/oag.git
cd oag
npm install

# Verify setup
npm run typecheck
npm run lint
npm test
```

## Development Workflow

### 1. Investigate Before Acting
- Read existing code in the relevant modules
- Understand current patterns and conventions
- Check for existing implementations
- Review related tests and ADRs

### 2. Plan Before Implementing
For non-trivial changes, create a plan covering:
- Problem statement
- Current state
- Proposed solution
- Affected components
- Test strategy
- Risks

### 3. Implement Incrementally
- Small, coherent changes
- Preserve existing contracts
- Follow established patterns
- Add tests for new behavior

### 4. Verify Rigorously
```bash
npm run typecheck    # TypeScript strict mode
npm run lint         # ESLint with TypeScript rules
npm run format:check # Prettier formatting
npm test             # All tests (unit + integration)
npm run build        # Production build
```

### 5. Self-Review
Before submitting, review your own changes as if reviewing another engineer's work:
- Logic bugs
- Race conditions
- Security issues (authorization bypasses, tenant leaks)
- Error handling
- Idempotency
- Test coverage

## Code Standards

### TypeScript
- Strict mode enabled
- No `any` types (use `unknown` with narrowing)
- Explicit return types for public APIs
- Zod schemas for all external inputs

### Testing
- Unit tests for pure functions
- Integration tests for component interactions
- Contract tests for interfaces
- Minimum 80% coverage threshold

### Git
- Conventional commits: `feat:`, `fix:`, `refactor:`, `test:`, `docs:`
- Small, focused commits
- No direct pushes to main (use PRs)

## Security Requirements

All changes must respect OAG security principles:

- **No AI Authorization** — Policy Engine is the sole decision authority
- **Deterministic Evaluation** — Same input = same output
- **Fail-Closed** — Unknown/errors = DENY
- **Tenant Isolation** — No cross-tenant data access
- **Audit Everything** — Every decision logged
- **Kill Switches** — Emergency stop capability

## Architecture Decisions

Significant architectural changes require an ADR (Architecture Decision Record):
1. Create `adr/NNN-title.md` using the template
2. Document context, decision, consequences
3. Get review before implementation

## Reporting Issues

- Security issues: See `SECURITY.md` (private disclosure)
- Bugs: Include reproduction steps, expected vs actual
- Features: Explain use case and rationale

## License

By contributing, you agree that your contributions will be licensed under the Apache 2.0 License.