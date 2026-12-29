# Phoenix Recon

Phoenix Recon is a local-first cybersecurity application reconstruction, code intelligence, and security auditing workbench designed for bug bounty hunters and penetration testers.

## Capabilities

1. **Source-Code Acquisition (Mode 1):** Immutable ingestion of Git repositories, ZIP archives (with streaming archive-bomb and path-traversal guards), and local directories.
2. **Scoped Live Application Reconstruction (Mode 2):** Strictly authorized, scope-gated capture of web pages, static assets, client-side routes, observed network requests, and valid source maps into a clean code-editor-style folder hierarchy (`pages/`, `assets/scripts/`, `assets/styles/`, `assets/images/`, `assets/fonts/`, `source-maps/`, `routes/`, `api-endpoints/`), paired with non-destructive JS/CSS beautification under `derived/deobfuscated/`.
3. **Code Intelligence & Security Auditing:** Pure-Python multi-language AST/structural parsing, endpoint & auth-diff comparison, original static security analysis, dependency advisory checks, manual verification workflow, and Markdown/JSON reporting.
4. **AI-Agent & Read-Only MCP Inspection:** Project-scoped read-only MCP stdio server and deterministic built-in `AgentSecurityInspector` over a unified read-only tool registry.

## Scope & Reconstruction Limitations

- A **live web reconstruction** (`origin_type = live_web`) captures only browser-accessible client-side assets, routes, valid exposed source maps, and observed traffic within the user-confirmed `acquisition_scopes`. It does **not** recover private backend server source code, server folders, or internal database schemas.
- Automated static findings start with `status = new` as review candidates and require manual verification before confirmation.

## Isolated Environment Setup

All Python and Node dependencies must remain isolated inside project-local environments (`.venv/` and `desktop/node_modules/`).

### Python Backend Setup
```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
```

### Desktop GUI Setup
```powershell
npm --prefix desktop install
```

## Verification & Development Commands

```powershell
# Backend tests
.venv\Scripts\python.exe -m pytest backend/tests -v

# Python bytecode sanity check
.venv\Scripts\python.exe -m compileall backend mcp

# Desktop typecheck, build, and tests
npm --prefix desktop run typecheck
npm --prefix desktop run build
npm --prefix desktop test
```

## Documentation

- `docs/API_CONTRACT.md` — Frozen local loopback REST API & DTO contract.
- `docs/SPEC_DEVIATIONS.md` — Documented specification deviations and rationale.
