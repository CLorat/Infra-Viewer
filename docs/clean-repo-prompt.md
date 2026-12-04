# Prompt: build the clean product repository

> Paste everything below the line into a new Claude Code session that has these repositories attached:
> **CLorat/Infra-Viewer** (prototype, read only), **CLorat/Tarol-Svelte**, **CLorat/Tarol-Net**, **CLorat/Tarol-Language**,
> and **CLorat/Tarol-Atlas** (the target).

---

You are building a **product** from a working prototype. Work autonomously until every phase below is done and its acceptance criteria pass. Do not stop after planning or after one phase. Ask me only if you are truly blocked, for example when a repository is missing or a decision would contradict this brief. For anything else, decide, write the decision down (ADR) and continue.

## Target

- Target repository: **`CLorat/Tarol-Atlas`**. It already has content: read it first, and build on what is there instead of replacing it. If something in it conflicts with this brief, say what conflicts in `docs/analysis.md` and decide in an ADR.
- Working branch: `main` is protected, so work on `feature/initial-product` and push regularly. Small commits, each one builds and passes its tests.
- Product name: **Tarol Atlas**. It is a **web app**: the Tarol-Net server serves the Svelte UI and the API, and people use it in the browser. It describes an on-premise IT and application landscape as code (in git), checks it, and shows it as navigable diagrams.

## Sources to study first (phase 0, read, don't copy blindly)

1. **CLorat/Infra-Viewer**, branch `claude/infra-landscape-viewer-9cthxy`. This is the prototype: TypeScript, React, Vite, elkjs, YAML. It is the **functional reference**, not the code base. Read:
   - `README.md` (all features and checks)
   - `landscape/*.yaml` (example model)
   - `schema/landscape.schema.json`
   - `src/model/*`: resolve, check, risk, views
   - `src/viewer/graph.ts` and `App.tsx` (layout, views, display modes)
   - `tests/*`
2. **CLorat/Tarol-Net**: the .NET backend foundation. Learn its conventions: project layout, hosting, DI, configuration, auth, persistence, testing, packaging/deployment. The server **must** be built on it.
3. **CLorat/Tarol-Svelte**: the Svelte frontend foundation. Learn its components, routing, state, styling/design tokens, API client and build. The UI **must** be built on it.
4. **CLorat/Tarol-Language**: language design. Use what fits: grammar approach, parser, AST, diagnostics, LSP/editor support, formatting. Use it as a library only where that is a clear win. Otherwise borrow its design principles.

Write `docs/analysis.md` covering:
- what the prototype does
- what each Tarol repository gives you
- the gaps you will have to fill.

## Product focus and scope

**Language first, then the tool.** The language is the product's core. The viewer is how people use it.

In scope now:
1. **The landscape language**
   - Concepts, taken from the prototype and cleaned up:
     - zones / VLANs with CIDRs and trust
     - elements (kinds, hosts, nesting)
     - interfaces / ports
     - connections
     - firewall rules
     - systems (applications)
     - business processes with CIA protection needs
     - risks
     - roles, device profiles, VPNs
     - cross-cutting concerns (aspects)
     - layout hints (`after`, `before`, `column`, `collapsed`, `hidden`)
     - diagram defaults (direction, spacing, detail)
   - **Syntax decision (ADR-001):**
     - Option (a): keep YAML with a JSON schema.
     - Option (b): a dedicated DSL based on Tarol-Language.
     - Option (c): DSL plus YAML import.
     - Judge them on readability in code review, editor support, error messages with file, line and column, diffs, and how easily people without a developer background can learn it.
     - Whatever you choose, provide a **converter for the prototype's YAML**, so its example landscape loads unchanged in meaning.
   - Model a spec: `docs/language/` with a reference for every construct and examples.
   - Validation with precise diagnostics (file, line, column, code, severity, message).
2. **The analysis engine** (server-side, in .NET)
   - Port the prototype's checks with the same codes and semantics, so the meaning stays comparable:
     - references
     - exposure / attack surface
     - firewall coverage (required flows, missing or denied rules)
     - CIA inheritance and single points of failure
     - risk acceptance
     - aspect gaps
   - Port the views: network, systems, servers / required-rule flows.
   - Port the prototype's tests as the acceptance suite, and add tests where the port changed behaviour.
3. **The server**, on Tarol-Net
   - It serves the web app (the built Svelte UI) and the API from one process.
   - Self-hosted on premise, and it must run on **any** server: Linux or Windows, as a container or as a plain service (systemd / Windows service), behind any reverse proxy. Don't depend on cloud services.
   - It reads a git repository of landscape files: a local path or clone/pull from a URL. It re-analyzes on change through a file watcher or webhook.
   - REST (or whatever Tarol-Net standardises) for:
     - model
     - diagnostics / findings
     - views
     - required flows (also as CSV)
     - search
   - Secondary: a small CLI (`check`, `rules`, `export`) on the same engine, so CI pipelines can validate a landscape repository without the server. Exit code ≠ 0 on errors.
4. **The viewer**, on Tarol-Svelte
   - Functionally equal to the prototype, with a cleaner product UX:
     - Network view
     - Systems view as a C4-style drill-down: overview of closed system boxes, then open a system to see all its parts, shared ones included.
     - Servers view with the needed rules
     - zoom, pan, fit
     - collapse / expand
     - search
     - details sidebar
     - findings panel
     - risks
     - attack surface
     - colour by C / I / A
     - Display menu with **simple** (default) and **detailed** presets
     - isolate the selection, with neighbours
     - system filter (only / hide)
     - SVG export
   - Layout with elkjs (or an equivalent). Keep the prototype's lessons:
     - `INCLUDE_CHILDREN` hierarchy handling
     - layout hints as invisible edges
     - `column` mapped to the layer constraint FIRST / LAST
     - refit after a re-layout
     - fit that keeps clear of the open panels
   - Deep links: the URL holds the view, the selection and the open system.

Out of scope now, but leave clean extension points:
- live status from GLPI, Prometheus, Alertmanager and Grafana
- writing back to the firewall
- editing in the UI
- multi-tenancy

Define the interfaces, for example an `IStatusProvider`, a findings source and element ops info, and document them in `docs/extensions.md`. Do not implement them.

## Phases and acceptance criteria

Keep `PROGRESS.md` at the repository root: phase, status, what's next, open decisions. Update it at the end of every phase. If the session is interrupted, it is how the next session continues.

| Phase | Deliverable | Done when |
|---|---|---|
| 0 | `docs/analysis.md`; ADR-001 (syntax); ADR-002 (architecture: solution layout, where analysis runs, API shape) | Documents committed |
| 1 | Repo skeleton on Tarol-Net + Tarol-Svelte, CI (build, test, lint), README with quick start | `build` and the empty test suite pass in CI |
| 2 | Language: grammar or schema, parser, resolver, diagnostics, prototype YAML converter, language reference docs | The prototype example landscape loads with 0 errors; tests for every construct and every diagnostic |
| 3 | Analysis engine: all prototype checks and views ported | Ported prototype tests pass; the findings for the example landscape match the prototype's, with differences listed and justified in `docs/port-notes.md` |
| 4 | Server and CLI: serves the web app, git source, watcher, API, CSV export, `check` / `rules` CLI | Integration tests against a temp git repo; runs both as a container and as a plain service on Linux and Windows; `check` exit codes tested |
| 5 | Viewer: all views and features listed above | Playwright end-to-end tests for overview → open system → isolate → back, filter, search, display presets, attack surface, needed rules; screenshots in `docs/` |
| 6 | Product polish: onboarding (empty state, "load example"), error states, keyboard shortcuts, accessibility basics, performance check with a generated landscape of 500 elements / 2000 connections (layout < 3 s) | Checklist in `PROGRESS.md` all ticked |
| 7 | Documentation: README, language reference, operating guide (deploy on premise as a container or service, reverse proxy, configure git source, backup), extension points | A new person can follow the README from clone to a running server |

## Working rules

- Follow the conventions of Tarol-Net and Tarol-Svelte strictly. If they are missing something you need, add it in this repository the same way. Note in `docs/upstream-suggestions.md` what should move into the foundations.
- Verify, don't assume. Run the tests, run the app, take screenshots and look at them before you call a UI phase done.
- No secrets in git. Configure through environment variables or settings files that follow Tarol-Net.
- Keep the example landscape from the prototype (`examples/webshop-fra1/`) as the demo and test fixture.
- After each phase: commit, push, update `PROGRESS.md`, then **continue with the next phase without waiting**.
- Finish with a summary covering:
  - what was built
  - the decisions you made (link the ADRs)
  - known gaps
  - what the next step would be (the live status integrations).
