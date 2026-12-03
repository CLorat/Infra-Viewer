# Infra Viewer

A **git-backed model of your infrastructure and application landscape**, with an operations focus:

* **Where does what run?** Network zones → hosts / clusters → services, nested as deep as you like.
* **How do things talk to each other?** Typed connections (sync, async, data, management, monitoring, backup…) with protocol, port, encryption, auth and data classification.
* **What is exposed?** Every interface declares its intended exposure (`public`, `partner`, `internal`, `private`).
* **Are the firewall rules right?** Rules live next to the model. `npm run check` verifies that every needed flow is allowed and that **nothing is opened more than necessary**. It runs in CI on every PR.
* **Cross-cutting concerns.** SOC/SIEM log forwarding, EDR, AD membership, monitoring and backup are declared once as *aspects*. They generate the connections (checked against the firewall like any other) and report **coverage gaps**.
* **Systems.** Business systems (Webshop, ERP, TMS, WMS …) group components *across* the network. An element can belong to several systems, e.g. a label printer used by both TMS and WMS.
* **Three views of one model.** *Network* (where things run), *Systems* (what belongs together) and *Servers* (server-to-server traffic and **the firewall rules you actually need**).
* **A zoomable, pannable viewer.** Collapse and expand any container (C4-style zoom levels). An attack-surface mode, check results and a details panel for every element and connection.

It is similar to IcePanel or C4, but the model is plain YAML in your repo and the checks are executable.

![overview](docs/overview.png)

![detail – icons, interfaces and cross-cutting badges](docs/detail.png)

## Quick start

```bash
npm install
npm run dev        # viewer on http://localhost:5173, live-reloads on every YAML change
npm run check      # validate model + firewall/exposure checks (exit 1 on errors)
npm run rules      # required server-to-server firewall flows (--missing, --csv)
npm test
npm run build      # static site in dist/ (host it on any web server, e.g. internal nginx)
```

Use another model directory with `LANDSCAPE_DIR=../my-infra/landscape npm run dev` or `npm run check -- ../my-infra/landscape`.
Other flags: `--strict` (fail on warnings), `--quiet` (hide info), `--json` (machine readable).

## The model

All `*.yaml` files below `landscape/` are merged. Split them however you like, for example one file per team or system plus one for firewall rules.
VS Code with the YAML extension gives autocompletion and validation from [`schema/landscape.schema.json`](schema/landscape.schema.json).

```yaml
zones:                               # network segments / VLANs, nestable
  - id: internet
    trust: untrusted                 # untrusted | partner | low | medium | high | restricted
    cidrs: [0.0.0.0/0]
  - id: dc
    name: Datacenter FRA-1
    cidrs: [10.0.0.0/16]
    zones:
      - { id: dmz, vlan: 110, trust: low,  cidrs: [10.0.110.0/24] }
      - { id: app, vlan: 120, trust: medium, cidrs: [10.0.120.0/24] }
      - { id: db,  vlan: 130, trust: high, cidrs: [10.0.130.0/24], microsegmented: true }  # also filter inside the VLAN

elements:
  - id: esx-01                       # physical host / hypervisor
    kind: host
    zone: mgmt
    tech: ESXi 8 on Dell R650
    meta: { rack: C10 }
  - id: reverse-proxy
    kind: loadbalancer
    zone: dmz
    parent: esx-01                   # "runs on" – a VM may live in another VLAN than its host
    ip: 10.0.110.10
    interfaces:
      - { id: https, port: 443, app: https, exposure: public, endpoint: "shop.example.com → NAT 203.0.113.10" }
  - id: k8s-prod
    kind: cluster                    # see "Element kinds" below
    zone: app
    children:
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

  - id: fs-01
    kind: fileshare
    zone: infra
    icon: icons/netapp.svg           # optional: Lucide icon name or image (vendor logo) next to the YAML
    interfaces:                      # one interface per share – same port is fine
      - { id: finance, port: 445, app: smb, endpoint: '\\corp.local\finance' }
      - { id: public,  port: 445, app: smb, endpoint: '\\corp.local\public' }

connections:                         # or declare them centrally
  - { from: erp, to: fs-01:finance, type: data, access: write, encrypted: true }   # access: read | write | read-write
  - { from: customer, to: reverse-proxy:https, type: sync, encrypted: true }

firewall:                            # first match wins, default deny between zones
  - { id: c-200, device: fw-core, from: app, to: orders-db, ports: 5432, ticket: SEC-123 }
  # from/to: zone id | element id | CIDR | any (or a list); ports: 443 | "8000-8100" | [80, 443]

policies:
  - id: no-internet-to-db
    deny: { from: internet, to: db }
  - id: tls-from-outside
    requireEncryption: { from: [internet, partner-net], to: any }
```

An element can point to what it runs on with `parent: <id>` or be nested under `children`. It is drawn inside its parent when both are in the same zone. Otherwise (e.g. a DMZ VM on an ESXi host in the management VLAN) it is drawn in its own zone, and the sidebar shows the *runs on* chain.

The example in `landscape/` is an on-premise datacenter: a perimeter and a core firewall; VLANs for DMZ, application, database, infrastructure, security operations, backup and management; ESXi hosts with VMs; physical DB servers with replication; an RKE2 Kubernetes cluster; AD; a file server with shares; an outbound proxy; a mail relay; a SIEM; a cloud EDR; and Veeam backup. The cross-cutting concerns are in `landscape/aspects.yaml`. Nothing in the tool is cloud-specific.

### Element kinds and icons

Every kind has its own icon and colour, so you can tell components apart at a glance (the legend lists those used):

`person` `external` `saas` · `service` `webapp` `function` · `database` `queue` `cache` `storage` `fileshare` · `loadbalancer` `gateway` `proxy` `mail` `firewall` `router` `switch` `vpn` · `host` `vm` `cluster` `namespace` `container` `system` · `directory` (AD/LDAP/IdP) `security` (SIEM, SOC tools) `monitoring` `backup` · `printer` `scanner` `device`

Override per element or zone with `icon:`, using any [Lucide](https://lucide.dev/icons) name (`server-cog`, `shield-check` …) or an image path relative to the YAML file. Images are embedded at build time, so vendor logos can live in the repo.

### Systems

Zones and hosts describe *where* something runs. Systems describe *what it is for*. One element can serve several purposes, so membership is many-to-many:

```yaml
systems:
  - id: tms
    name: TMS
    owner: team-logistics
    criticality: high
    icon: truck
  - id: wms-new
    name: WMS (new)

elements:
  - id: tms-app
    systems: [tms]                       # inherited by everything below it
    children: [ ... ]
  - id: label-printers
    kind: printer
    systems: [tms, wms-new]              # shared device
  - id: hand-scanners
    kind: scanner
    systems: [crossdock, wms-legacy, wms-new]
```

System ids have their own namespace, so a system `erp` and an element `erp` can coexist. Unknown systems are errors, and empty systems are warnings. Aspect selectors also accept `systems: [...]`, e.g. "every WMS component must have EDR".

### Views

| View | Shows | Use it for |
|---|---|---|
| **Network** | Zones / VLANs → hosts → components, as modelled | Where does what run, what is exposed |
| **Systems** | One box per system. Elements shared by several systems get their own box (*TMS + WMS (new)*) with the systems' colours on top. Neighbours outside the systems are grouped on the left | Who owns what, what a system depends on, which devices are shared |
| **Servers** | Component connections rolled up to the network endpoints that carry them (the VM, physical host, cluster or appliance with the IP). Every server shows the components it runs | **What the firewall actually sees**, and which rules are needed |

In the Servers view, **Needed rules** lists every flow that crosses a firewall, with source and destination IPs, port, the matching rule and how many component connections need it. A flow is *allowed*, *missing* (no rule) or *denied*. Click a row to see the flow and the component connections behind it, filter for missing flows, or download it as CSV for the firewall team. The same list is available on the command line:

```bash
npm run rules                 # table
npm run rules -- --missing    # only what is not allowed yet (exit 1 if any)
npm run rules -- --csv > flows.csv
```

![systems view – shared printers and scanners in their own boxes](docs/systems.png)

![servers view – needed rules and the component connections behind a flow](docs/servers.png)

### Cross-cutting concerns (aspects)

Things like the SIEM, EDR, Active Directory, monitoring or backup touch almost every system. Drawing all those lines by hand would bury the diagram, so you declare them once:

```yaml
aspects:
  - id: soc-logging
    name: SOC log forwarding
    icon: radar
    color: "#be123c"
    target: siem:syslog            # element:interface
    direction: push                # push: member → target · pull: target → member
    encrypted: true
    members:                       # selector – all criteria must match
      zones: [dc]
      kinds: [host, firewall, loadbalancer, proxy, mail, directory, fileshare, cluster]
    expect:                        # who *should* be covered → the rest are gaps
      zones: [dc]
      kinds: [host, firewall, loadbalancer, proxy, mail, directory, fileshare, cluster]

  - id: node-monitoring
    target: prometheus
    direction: pull
    interface: { id: node-exporter, port: 9100, exposure: internal }   # added to every member
    members: { zones: [dc], kinds: [host], exclude: [esx-01] }

  - id: vm-backup                  # coverage only – no target, no connections
    members: { runsOn: [esx-01, esx-02], ids: [orders-db] }
    expect:  { kinds: [database, fileshare, directory] }
```

Selectors: `ids`, `kinds`, `zones` (including sub-zones), `tags`, `systems`, `runsOn` (anywhere below these elements), `exclude`.
An element can opt in with `aspects: [edr]` or out with `aspects: ["!soc-logging"]`.

* Each member gets a generated connection, so `npm run check` tells you whether the firewall actually lets the logs, agents or scrapes through.
* Elements matched by `expect` that aren't members are reported as `aspect-gap` (e.g. "pg-02 is not covered by SOC log forwarding").
* In the viewer, the **Cross-cutting** panel lists every aspect with coverage and gap counts. Clicking one highlights its members and target, marks gaps in red and shows the flows. Every element carries small badges for the aspects it belongs to (a hollow red badge means a gap).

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
| `overbroad-rule` | warning | The rule opens other interfaces besides the ones that are used (e.g. a whole zone instead of one host). Interfaces sharing host + port (several SMB shares) count as one |
| `overbroad-ports` | warning | The port range is wider than the ports actually used |
| `undeclared-port` | warning | The rule opens a port on an element that declares no interface on it |
| `unencrypted-crossing`, `encryption-unknown` | warning | Plaintext over a boundary, or encryption undeclared towards untrusted/partner zones |
| `public-in-trusted-zone` | warning | A public interface sits in a high/restricted zone |
| `aspect-gap` | warning | An element that should be covered by a cross-cutting aspect (SIEM, EDR, backup …) isn't |
| `broad-source`, `public-not-reachable`, `no-auth` | info | Hints for tightening the model |
| `unknown-ref`, `duplicate-id`, `ambiguous-interface`, … | error | Model integrity |

A source CIDR that is not inside any known zone is treated as **untrusted** (internet).

## Viewer

* **Layout**: zones are placed left to right (`⇢`) or top to bottom (`⇣`) **in the order they are declared**, e.g. Internet → DMZ → App → DB → Management. Connections against that order (outbound to the internet, monitoring scrapes …) are drawn backwards, with the arrowhead at the start of the line.
* **Pan**: drag the background or scroll with a trackpad. **Zoom**: mouse wheel or pinch, `+`/`−` buttons, `F` to fit.
* **Zoom levels**: *Zones* shows only zone-to-zone traffic, *Hosts* collapses hosts and clusters, *All* shows everything. Double-click any container to collapse or expand it. Edges are aggregated onto the visible parent.
* **Attack surface**: highlights everything reachable from the internet (🌐) and how many hops downstream (`+n`) each element is.
* **Click** an element, zone or edge for details: interfaces with the rules that open them, incoming and outgoing connections with the allowing rules, findings, metadata and links.
* **Systems panel**: click a system to highlight its parts and zoom to them. Elements show the systems they belong to in the sidebar.
* **Checks panel**: click a finding to jump to it. **Search** (`/`) by name, id, tag, tech, owner or IP.
* **Legend**: lists the edge colours and lets you filter by connection type. **⤓ SVG** exports the current view.

## Project layout

```
landscape/          the example model (replace with yours)
schema/             JSON schema for editor support
src/model/          parser, resolver, checks, derived views (no browser deps; used by CLI, viewer and tests)
src/cli/check.ts    CI entry point
src/cli/rules.ts    required firewall flows (table / CSV)
src/viewer/         React + SVG viewer, ELK for hierarchical layout
tests/              vitest
```

## Ideas / next steps

* Importers that generate `firewall.yaml` from the real firewall config (FortiGate, Palo Alto, Check Point, OPNsense/pfSense, iptables/nftables exports), so the checks compare **deployed** rules with the model.
* Importers for inventory (vCenter, NetBox, CMDB) to generate hosts, VMs and IPs.
* Manual layout hints saved back to git, saved views per audience (ops, security, dev).
* Show diffs between git revisions in the viewer (what does this PR open up?).
