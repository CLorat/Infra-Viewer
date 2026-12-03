# Infra Viewer

A **git-backed model of your infrastructure and application landscape**, with an operations focus:

* **Where does what run?** Network zones → hosts / clusters → services, nested as deep as you like.
* **How do things talk to each other?** Typed connections (sync, async, data, management, monitoring, backup…) with protocol, port, encryption, auth and data classification.
* **What is exposed?** Every interface declares its intended exposure (`public`, `partner`, `internal`, `private`).
* **Are the firewall rules right?** Rules live next to the model. `npm run check` verifies that every needed flow is allowed and that **nothing is opened more than necessary**. It runs in CI on every PR.
* **A zoomable, pannable viewer.** Collapse and expand any container (C4-style zoom levels). An attack-surface mode, check results and a details panel for every element and connection.

It is similar to IcePanel or C4, but the model is plain YAML in your repo and the checks are executable.

![overview](docs/overview.png)

## Quick start

```bash
npm install
npm run dev        # viewer on http://localhost:5173, live-reloads on every YAML change
npm run check      # validate model + firewall/exposure checks (exit 1 on errors)
npm test
npm run build      # static site in dist/ (host it on GitHub Pages, S3, nginx …)
```

Use another model directory with `LANDSCAPE_DIR=../my-infra/landscape npm run dev` or `npm run check -- ../my-infra/landscape`.
Other flags: `--strict` (fail on warnings), `--quiet` (hide info), `--json` (machine readable).

## The model

All `*.yaml` files below `landscape/` are merged. Split them however you like, for example one file per team or system plus one for firewall rules.
VS Code with the YAML extension gives autocompletion and validation from [`schema/landscape.schema.json`](schema/landscape.schema.json).

```yaml
zones:                               # network segments, nestable
  - id: internet
    trust: untrusted                 # untrusted | partner | low | medium | high | restricted
    cidrs: [0.0.0.0/0]
  - id: aws-prod
    cidrs: [10.10.0.0/16]
    zones:
      - { id: dmz,  trust: low,  cidrs: [10.10.1.0/24] }
      - { id: data, trust: high, cidrs: [10.10.3.0/24], microsegmented: true }  # also filter inside the zone

elements:
  - id: k8s-prod
    kind: cluster                    # person, external, saas, service, webapp, database, queue, cache,
    zone: app                        # storage, loadbalancer, gateway, firewall, host, vm, cluster,
    children:                        # namespace, container, function, system
      - id: checkout-api             # inherits zone "app", runs on k8s-prod
        kind: service
        tech: Kotlin / Spring Boot
        owner: team-checkout
        tags: [pci]
        interfaces:
          - { id: https, port: 8443, app: https, exposure: internal }
        connections:                 # outgoing, "from" is implied
          - to: orders-db:postgres   # element:interface
            type: sync
            encrypted: true
            auth: password
            data: [orders, pii]
        links: { repo: https://git.example.com/checkout }
        meta: { anything: you like }  # free metadata, shown in the viewer

connections:                         # or declare them centrally
  - { from: customer, to: edge-lb:https, type: sync, encrypted: true }

firewall:                            # first match wins, default deny between zones
  - { id: fw-300, device: sg-data, from: app, to: orders-db, ports: 5432, ticket: SEC-123 }
  # from/to: zone id | element id | CIDR | any (or a list); ports: 443 | "8000-8100" | [80, 443]

policies:
  - id: no-internet-to-data
    deny: { from: internet, to: data }
  - id: tls-from-outside
    requireEncryption: { from: [internet, partner-net], to: any }
```

An element can also point to its host with `parent: <id>` instead of nesting it under `children`. If an element sets a different `zone` than its parent, it is drawn in that zone.

## What `npm run check` verifies

| Code | Severity | Meaning |
|---|---|---|
| `connection-not-allowed` | error | A connection crosses a zone boundary (or a micro-segmented zone) and no rule allows it |
| `connection-denied` | error | A deny rule matches before any allow rule |
| `over-exposed` | error | A rule makes an interface reachable from less-trusted sources than its `exposure` permits (e.g. internet → `internal`) |
| `exposure-violation` | error | A declared connection uses an interface from a zone its exposure does not permit |
| `policy-violation` | policy | A connection or rule breaks a `deny` / `requireEncryption` policy |
| `any-any-rule`, `any-port-rule` | error/warn | Rules without port restriction (error when the source is untrusted) |
| `unused-rule` | warning | No declared connection needs this rule. Remove it or model the flow |
| `shadowed-rule` | warning | Everything this rule matches is already handled by earlier rules |
| `overbroad-rule` | warning | The rule opens other interfaces besides the ones that are used (e.g. a whole zone instead of one host) |
| `overbroad-ports` | warning | The port range is wider than the ports actually used |
| `undeclared-port` | warning | The rule opens a port on an element that declares no interface on it |
| `unencrypted-crossing`, `encryption-unknown` | warning | Plaintext over a boundary, or encryption undeclared towards untrusted/partner zones |
| `public-in-trusted-zone` | warning | A public interface sits in a high/restricted zone |
| `broad-source`, `public-not-reachable`, `no-auth` | info | Hints for tightening the model |
| `unknown-ref`, `duplicate-id`, `ambiguous-interface`, … | error | Model integrity |

A source CIDR that is not inside any known zone is treated as **untrusted** (internet).

## Viewer

* **Pan**: drag the background or scroll with a trackpad. **Zoom**: mouse wheel or pinch, `+`/`−` buttons, `F` to fit.
* **Zoom levels**: *Zones* shows only zone-to-zone traffic, *Systems* collapses hosts and clusters, *All* shows everything. Double-click any container to collapse or expand it. Edges are aggregated onto the visible parent.
* **Attack surface**: highlights everything reachable from the internet (🌐) and how many hops downstream (`+n`) each element is.
* **Click** an element, zone or edge for details: interfaces with the rules that open them, incoming and outgoing connections with the allowing rules, findings, metadata and links.
* **Checks panel**: click a finding to jump to it. **Search** (`/`) by name, id, tag, tech, owner or IP.
* **Legend**: lists the edge colours and lets you filter by connection type. **⤓ SVG** exports the current view.

## Project layout

```
landscape/          the example model (replace with yours)
schema/             JSON schema for editor support
src/model/          parser, resolver, checks (no browser deps; used by CLI, viewer and tests)
src/cli/check.ts    CI entry point
src/viewer/         React + SVG viewer, ELK for hierarchical layout
tests/              vitest
```

## Ideas / next steps

* Importers that generate `firewall.yaml` from AWS security groups, Terraform state, iptables or a firewall vendor export, so the checks compare **real** rules with the model.
* Manual layout hints saved back to git, saved views per audience (ops, security, dev).
* Show diffs between git revisions in the viewer (what does this PR open up?).
