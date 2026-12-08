# Contributing to `@adamblansett/auth-session-shield`

Thank you for your interest in contributing! This library is designed to remain lightweight, deterministic, and dependency-free.

## Prerequisites

- **Node.js** `>= 20.0.0`
- **npm** (uses the lockfile in `package-lock.json`)

## Development Setup

```bash
git clone https://github.com/adamblansett/auth-session-shield.git
cd auth-session-shield
npm install
```

## Verification Commands

Run the full verification suite before opening a pull request:

```bash
npm run lint
npm run typecheck
npm run build
npm test
```

You can also inspect the published package contents locally with:

```bash
npm pack --dry-run
```

## Coding Guidelines

- **Zero runtime dependencies**: Do not add entries to `dependencies` in `package.json`. Framework integrations belong behind optional `peerDependencies` under dedicated subpath exports.
- **Strict TypeScript**: `strict`, `noUncheckedIndexedAccess`, `noUnusedLocals`, and `noUnusedParameters` are enforced. Avoid `any` (`@typescript-eslint/no-explicit-any` is an error) and use inline `type` imports (`@typescript-eslint/consistent-type-imports`).
- **SSR & Browser safety**: Core modules must work safely in both browser runtimes and Node/SSR environments (e.g., guard globals like `BroadcastChannel`, `atob`, `Request`).
- **Deterministic tests**: Use injected `now?: () => number` clocks and `MemoryTabSyncBus` in unit tests rather than flaky real-time sleeps whenever possible.
- **Documentation & changelog**: Update `README.md` and `CHANGELOG.md` for user-facing API changes.
