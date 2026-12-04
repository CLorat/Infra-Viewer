# Infra Viewer

A **git-backed model of your infrastructure and application landscape**, with an operations focus:

* **Where does what run?** Network zones → hosts / clusters → services, nested as deep as you like.
* **How do things talk to each other?** Typed connections (sync, async, data, management, monitoring, backup…) with protocol, port, encryption, auth and data classification.
* **What is exposed?** Every interface declares its intended exposure (`public`, `partner`, `internal`, `private`).
* **Are the firewall rules right?** Rules live next to the model. `npm run check` verifies that every needed flow is allowed and that **nothing is opened more than necessary**. It runs in CI on every PR.
* **Cross-cutting concerns.** SOC/SIEM log forwarding, EDR, AD membership, monitoring and backup are declared once as *aspects*. They generate the connections (checked against the firewall like any other) and report **coverage gaps**.
* **Systems.** Business systems (Webshop, ERP, TMS, WMS …) group components *across* the network. An element can belong to several systems, e.g. a label printer used by both TMS and WMS.
* **Processes, protection needs and risks.** Business processes carry CIA needs (confidentiality, integrity, availability). These are passed down to systems, components and servers and drive the checks. Every finding is rated and stays a problem until a risk covering it is **accepted** by its owner with a reason and an expiry date.
* **Roles, devices and VPNs.** Roles say what people may use; device profiles (office laptops, admin workstations, shared warehouse PCs) say from where. The tool derives each device's security baseline from the protection needs it can reach, shows what the firewall really lets each role reach, and checks VPN pools and site-to-site selectors.
* **Intent vs. reality.** GLPI is the inventory, this repo is the intent. `npm run sync` pulls assets, changes and problems from GLPI and targets and alerts from Prometheus / Alertmanager. The viewer shows them on the diagram, and the checks report what differs: servers missing in GLPI, wrong IPs, retired assets still in use, unmodelled servers, targets down, things that should be monitored but aren't. Grafana dashboards are linked per element.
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
npm run devices    # target configuration per device profile (e.g. the Intune to-do list)
npm run sync       # live status from GLPI / Prometheus / Alertmanager into status/ (see below)
npm test
npm run build      # static site in dist/ (host it on any web server, e.g. internal nginx)
```

### Run it locally in JetBrains Rider (or WebStorm / IntelliJ)

1. Install **Node.js 22 LTS** (22.12 or newer) and **git**. Rider includes the JavaScript/TypeScript support; no extra plugin is needed.
2. **Get the code:** *File › New › Project from Version Control*, paste the repository URL, then switch to the branch with *Git › Branches* (bottom-right corner). Or use `git clone` and *File › Open* on the folder (open the **folder**, not a file).
3. Rider sees `package.json` and offers **npm install** in a notification. Click it, or run `npm install` in the *Terminal* tool window.
4. In the run configuration dropdown at the top right, pick **Viewer (npm run dev)** and press ▶. Then open <http://localhost:5173>. These configurations come from `.run/`.
   * If the dropdown is empty, open `package.json` and click ▶ next to `"dev"`.
   * Every YAML change in `landscape/` shows up in the browser at once. Edit, save, look.
5. The other configurations:
   * **Check model** – the CI check
   * **Check with live status** – compares with the demo GLPI / Prometheus data in `status/`
   * **Needed firewall rules**
   * **Device profiles**
   * **Tests**, and **Tests (Vitest, debuggable)** for breakpoints in `src/model`.
6. **YAML completion and validation:** Rider may pick up the schema from the comment at the top of each YAML file. If completion doesn't show up: *Settings › Languages & Frameworks › Schemas and DTDs › JSON Schema Mappings* › `+` › schema file `schema/landscape.schema.json` › add the directory `landscape`.
7. Optional: under *Settings › Languages & Frameworks › Node.js*, check that the Node interpreter is version 22 or newer and the package manager is npm.

To try your own model next to the example, point the run configuration at it: add the environment variable `LANDSCAPE_DIR=../my-infra/landscape` to *Viewer* (*Edit Configurations…*).

Use another model directory with `LANDSCAPE_DIR=../my-infra/landscape npm run dev` or `npm run check -- ../my-infra/landscape`.
Other flags: `--strict` (fail on warnings), `--quiet` (hide info), `--json` (machine readable), `--accepted` (also list accepted findings), `--now 2027-04-01` (evaluate risk expiry as of another day), `--status` (also compare with the live status in `status/`).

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

### Processes and protection needs (CIA)

Protection needs are set where the business decides them, on **processes**, and passed down with the maximum principle (as in BSI IT-Grundschutz):

```yaml
processes:
  - id: outbound-shipping
    name: Outbound shipping
    owner: Head of Logistics
    hours: 24x7
    cia: { c: normal, i: high, a: very-high }   # normal | high | very-high
    rto: 2h
    rpo: 15m
    systems: [wms-new, wms-legacy, tms]
```

1. **Process → system:** the maximum of all processes the system supports. Its RTO/RPO is the strictest of them.
2. **System → component:** the maximum of its systems. A label printer used by TMS *and* WMS gets the higher value.
3. **Component → server:** a VM or host gets the maximum of everything running on it.
4. **Overrides:** `cia:` on a system or element can always raise a value. Lowering it requires `ciaReason:` ("12 spare printers on site"); otherwise a `cia-lowered` warning is reported and the inherited value is kept.

The viewer explains every value ("availability very high, from Outbound shipping → WMS (legacy)"). **Display → Colour by C / I / A** colours the diagram by protection need, and clicking a process highlights everything it depends on. Declare `redundancy: none | active-passive | active-active | cluster` on components so single points of failure can be checked.

### Risks

Each finding gets a **rating**: likelihood (severity, +1 if reachable from the internet) × impact (the protection needs of what it affects). The same plaintext connection is *low* for a normal system and *high* for one with integrity very high.

A finding stays a **problem** until a risk in `risks:` covers it and is accepted:

```yaml
risks:
  - id: R-2026-014
    title: Handheld scanners use telnet to WMS (legacy)
    covers: { code: [unencrypted-crossing, cia-no-auth], from: hand-scanners, to: wms-legacy }
    owner: Head of Logistics
    status: accepted          # open | mitigating | accepted | closed
    until: 2027-03-31         # required – afterwards it is a problem again
    reason: Scanner VLAN is isolated; WMS (legacy) is switched off after the migration
    change: CHG-1234          # e.g. the GLPI change that removes it

  - id: R-2026-020            # a risk the tool cannot detect itself
    title: Only one developer knows the crossdock planner
    systems: [crossdock]
    status: open
```

* `covers` matches findings by `code`, `refs` (ids that must appear in the finding), `from` / `to` and `message`.
* Accepted findings don't count and don't fail CI. They are shown dimmed, with the risk and its expiry date.
* 30 days before expiry you get `risk-expiring`. After expiry, `risk-expired` is an error and the covered findings are problems again.
* An acceptance without `owner`, `reason` or `until` is invalid. A risk whose finding has gone is reported as `risk-stale`. Open risks without `covers` are listed as problems (`risk-open`).
* Accepting a risk is a pull request. Put `landscape/risks.yaml` under CODEOWNERS so the owner has to approve.
* In the viewer, **Risks** opens the register. Clicking a risk highlights what it affects.

![risk register, protection needs of a shared scanner and accepted findings](docs/risks.png)

### Roles, device profiles and VPNs

```yaml
baselines:                       # cumulative: "high" includes "normal"
  normal: [edr, disk-encryption, patching]
  high: [mfa, no-local-admin]
  very-high: [usb-block, app-allowlist]

profiles:
  - id: office-laptop
    kind: laptop                 # laptop | desktop | smartphone | tablet | scanner | device
    zone: office
    count: 120
    managedBy: intune
    controls: [edr, disk-encryption, patching, mfa]   # enforced today
  - id: warehouse-pc
    kind: desktop
    zone: wh-clients
    shared: true                 # shared devices carry the role themselves
    roles: [warehouse-worker]

roles:
  - id: finance-clerk
    group: GG-Finance            # membership lives in AD / Entra
    profiles: [office-laptop]
    software: [erp-client]
    access:
      - { to: erp:api, encrypted: true, auth: saml }
  - id: it-admin
    privileged: true             # only from devices used by privileged roles alone
    profiles: [admin-workstation]
    access: [bastion:ssh]

vpns:
  - id: remote-access
    type: point-to-site
    gateway: fw-perimeter
    ike: ikev2
    proposal: aes256gcm-prfsha384-ecp384
    auth: [certificate, entra-mfa]
    pools: [{ profile: office-laptop, cidr: 10.99.20.0/24, zone: vpn-office }]
  - id: s2s-hamburg
    type: site-to-site
    sites:
      - { gateway: fw-perimeter, zones: [dc], networks: [10.0.120.0/24] }
      - { gateway: fw-site-hh,   zones: [wh], networks: [10.40.0.0/16] }
```

* Every profile becomes a client element in its zone, plus one element per VPN pool (in a zone of its own). Every role access becomes a connection from those, so the firewall checks cover people too.
* **Baseline:** a device needs the controls for the strictest confidentiality/integrity its roles can reach. Privileged roles always need *very high*. Missing controls are reported as `device-baseline`. `npm run devices` lists required vs. enforced controls per profile, which you can use as the target for Intune configuration and compliance profiles.
* **Over-reach:** the firewall sees networks, not roles. `role-overreach` lists what a role can reach only because it shares a VLAN or VPN pool with other roles (or because a rule opens more than any role needs). The fix is a VLAN or VPN pool per role group.
* **Privileged access:** `privileged-shared-device` (an admin role shares a device profile with normal roles) and `privileged-target-reachable` (an admin target is reachable from normal devices).
* **VPN:** `vpn-not-covered` (traffic between the sites is outside the traffic selectors), `vpn-selector-unused` / `vpn-selector-broad`, `vpn-pool-overlap`, `vpn-no-mfa` (pool reaches high-need systems without MFA), `vpn-weak-crypto`.
* In the viewer, **Access** lists roles and profiles (click to highlight). A device shows its roles, the baseline it needs (✓ enforced / ✗ missing) and its networks.

![device profile with roles, required baseline and over-reach findings](docs/access.png)

### Live status: GLPI, Prometheus, Grafana

The YAML says what **should** be. GLPI knows what **exists**, and Prometheus knows what **runs**. Neither is copied into the model.
`npm run sync` reads them into `status/*.json`, and the analysis matches them to the elements:

```yaml
# landscape.yaml – URLs only. Tokens come from environment variables.
integrations:
  glpi:         { url: https://glpi.example.internal, staleDays: 30 }
  prometheus:   { url: http://prometheus.example.internal:9090, instanceLabel: instance }
  alertmanager: { url: http://alertmanager.example.internal:9093 }
  grafana:
    url: https://grafana.example.internal
    dashboards:                    # per element kind (or "default"); {host} {id} {ip} {instance} {name}
      host: /d/rYdddlPWk/node-exporter-full?var-instance={host}:9100
      database: /d/postgres/postgresql?var-instance={host}:9187

elements:
  - id: rabbitmq
    inventory: [mq-01, mq-02, mq-03]                 # GLPI names, if they differ from the id
    monitor: [mq-01:15692, mq-02:15692, mq-03:15692] # Prometheus instances, if they differ
  - id: some-saas-thing
    inventory: false                                  # not an asset – don't expect it in GLPI

profiles:
  - id: warehouse-pc
    inventory: { name: "^WH-PC-" }                    # or { type: Laptop, group: Office }
```

**Matching.** A GLPI asset or Prometheus target belongs to an element when one of these matches:
* its name: `inventory:` / `monitor:` / `hostname:` or the id (case-insensitive, without the domain)
* its IP
* an IP inside the element's range (e.g. 40 handheld scanners in `10.40.10.64/26`)
* for blackbox probes, a public interface `endpoint`.

GLPI computers that match a profile's `inventory:` count as that profile's devices. Nothing needs to be maintained in GLPI for this; the Fields plugin is not needed.

**Running the sync** (e.g. with cron or a systemd timer, as a read-only API user):

```bash
export GLPI_APP_TOKEN=…  GLPI_USER_TOKEN=…   # GLPI: Setup > General > API (API client), user preferences > API token
export PROMETHEUS_TOKEN=…                    # only if Prometheus sits behind an auth proxy
npm run sync                                 # all sources → status/glpi.json, status/monitoring.json
npm run sync -- monitoring                   # only Prometheus / Alertmanager (e.g. every minute)
npm run sync -- glpi --incidents             # only GLPI (e.g. every 30 min), also open incidents on assets
npm run sync -- --publish /var/www/infra-viewer/status.json   # merged file next to the built viewer
```

GLPI is read through its REST API (`apirest.php`), which GLPI 10 and 11 both provide. The sync reads these asset types:
* computers
* network equipment
* printers
* peripherals
* phones (handhelds)

For each asset it reads the IP addresses, operating system, state, serial number and last inventory date. It also reads changes and problems with their linked assets. The viewer only reads `status.json` (every 60 s) and re-runs the checks in the browser, so no backend is needed. The dev server serves `status/` as `/status.json` and reloads on every sync. `status/` contains **demo data** for the example (`"demo": true`); in a real repository add `status/` to `.gitignore`.

**In the viewer**
* **Ops** opens the operations panel with:
  * alerts (firing and silenced)
  * targets that are down
  * open problems
  * changes, open and recently closed, each linking to GLPI.

  Click a row to highlight the affected elements.
* **Display → Live status badges** puts a badge on every element:
  * a dot: Prometheus health is green, partly down amber, down red
  * 🔔 firing alerts
  * ⚠ open problems
  * 🛠 open changes.
* The sidebar of an element shows its alerts, its targets with errors, its changes and problems, and its GLPI assets (model, serial number, operating system, state, last seen) with links. A device profile shows how many devices GLPI really has, by model and OS.

![operations panel, live badges and GLPI / Prometheus details of an element](docs/ops.png)

**Checks** (only with live status: in the viewer always, on the command line with `npm run check -- --status`; plain `npm run check` stays stable for CI):

| Code | Severity | Meaning |
|---|---|---|
| `target-down` | error | A Prometheus target of the element is down (rated by its availability need) |
| `alert-firing` | by alert severity | Firing alert on an element or a system (label `system: wms-new`); silenced alerts are ignored |
| `problem-open` | warning | Open GLPI problem on a modelled asset |
| `monitoring-missing` | warning | Member of a pull monitoring aspect (or `monitor:` set) but Prometheus has no target |
| `inventory-missing` | warning | A server, VM, network device, printer … in the model is not in GLPI |
| `inventory-ip-mismatch` | warning | Model and GLPI disagree on the IP, so firewall rules may point to the wrong host |
| `inventory-inactive` | warning | The model uses an asset GLPI calls retired / decommissioning / in stock |
| `status-stale` | warning | The sync has not run for longer than `maxAgeHours` (GLPI, default 24) / `maxAgeMinutes` (Prometheus, default 30) |
| `inventory-unmodelled`, `monitoring-unmodelled` | info | Active GLPI assets / Prometheus targets nobody modelled (shadow IT, forgotten servers) |
| `inventory-stale`, `profile-count`, `risk-change-done` | info | Agent not reporting for `staleDays` · device profile count differs from GLPI · the GLPI change of an open risk is done – verify and close the risk |

Risks can cover live findings like any other, e.g. to accept that `sftp-gw` is deliberately not in GLPI.

### Layout hints and filters

The layout is automatic (ELK, layered). There are no coordinates in git, so diagrams never go stale. You can steer it:

```yaml
diagram:                       # defaults, in any file
  direction: right             # right | down   (⇢ / ⇣ in the viewer)
  spacing: normal              # compact | normal | wide
  detail: simple               # simple | detailed – default of the Display menu (see Viewer)

zones:
  - id: backup
    layout: { after: db }      # right of (or below) the Database zone
elements:
  - id: monitoring
    layout: { collapsed: true }          # starts collapsed
  - id: lab-box
    layout: { hidden: true }             # only drawn with "show hidden"
  - id: edge-router
    layout: { column: first }            # first column inside its zone (or last)
  - id: reporting
    layout: { before: [erp], after: [orders-db] }
systems:
  - id: wms-legacy
    layout: { hidden: true }             # system starts hidden in the viewer
```

`after` / `before` work between elements and between zones (sibling zones such as `db` and `backup` work best). Under the hood they are invisible edges that only push the layering. Exact rows or columns cannot be set, and the order within a column stays up to the layout engine. Unknown ids are reported as `unknown-ref`.

In the **Systems** panel every system has **only** and **👁** buttons:
* **only** shows just that system, with its hosts and zones. Click more systems to add them. By default the direct neighbours are shown too (*with neighbours*), so you see what the system talks to.
* **👁** hides a system. Parts shared with a visible system stay, e.g. the RabbitMQ used by Webshop *and* WMS (new).

A banner at the top shows the active filter, with *show all*. The view zooms to fit after every filter change.

![only WMS (new), without neighbours](docs/filter.png)

### Views

| View | Shows | Use it for |
|---|---|---|
| **Network** | Zones / VLANs → hosts → components, as modelled | Where does what run, what is exposed |
| **Systems** | C4-style: starts as an **overview** with one closed box per system (name, owner, description) and the traffic between them. **Click a system to open it**: its box then holds all its parts, shared ones included, working together, and the other systems stay closed around it. Elements shared by several systems get their own box (*TMS + WMS (new)*) while no system is open. Neighbours outside the systems are grouped in *Outside these systems* | Who owns what, what a system consists of and depends on, which devices are shared |
| **Servers** | Component connections rolled up to the network endpoints that carry them (the VM, physical host, cluster or appliance with the IP). Every server shows the components it runs | **What the firewall actually sees**, and which rules are needed |

In the Servers view, **Needed rules** lists every flow that crosses a firewall, with source and destination IPs, port, the matching rule and how many component connections need it. A flow is *allowed*, *missing* (no rule) or *denied*. Click a row to see the flow and the component connections behind it, filter for missing flows, or download it as CSV for the firewall team. The same list is available on the command line:

```bash
npm run rules                 # table
npm run rules -- --missing    # only what is not allowed yet (exit 1 if any)
npm run rules -- --csv > flows.csv
```

In the Systems view, *Overview* (toolbar) or *All systems* in the banner closes everything again; *All* opens every system. With *Selecting a system shows only its parts* on (Display menu), an opened system shows only the systems it talks to; turn it off to keep every system on the canvas.

![systems view – overview, one box per system](docs/systems.png)

![systems view – WMS (new) opened: all its parts, the systems it talks to closed around it](docs/system-open.png)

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
| `cia-encryption-unknown`, `cia-plaintext` | warning | Encryption is not declared on a boundary crossing, or plaintext is used inside a zone, although confidentiality/integrity needs are high |
| `cia-zone` | warning | Something with confidentiality high or above runs in a low/partner/untrusted zone |
| `cia-spof` | warning | Availability very high but `redundancy: none` |
| `cia-no-auth`, `redundancy-unknown`, `system-without-process` | info | Missing authentication towards integrity-high targets, undeclared redundancy, systems without a process |
| `cia-lowered` | warning | A protection need is lowered without `ciaReason` |
| `risk-expired`, `risk-incomplete` | error | An acceptance has expired, or is missing owner/reason/expiry |
| `risk-expiring`, `risk-stale`, `risk-reopened`, `risk-open` | warning | Expires within 30 days · covers nothing any more · closed but the finding is back · open risk not accepted |
| `broad-source`, `public-not-reachable`, `no-auth` | info | Hints for tightening the model |
| `unknown-ref`, `duplicate-id`, `ambiguous-interface`, … | error | Model integrity |

A source CIDR that is not inside any known zone is treated as **untrusted** (internet).

## Viewer

The diagram starts **simple** so it stays readable; turn on what you need in the **Display** menu (top right):

| Option | simple | detailed |
|---|---|---|
| Interfaces on boxes (ports with their protocol) | – | ✓ |
| Port labels on lines (shown on the selected line anyway) | – | ✓ |
| Cross-cutting badges (monitoring, backup, logging … dots) | – | ✓ |
| Finding counters | ✓ | ✓ |
| Live status badges (GLPI / Prometheus) | – | ✓ |
| **Selecting a system shows only its parts** | ✓ | ✓ |

The choice is saved per browser; *reset* goes back to the model's `diagram.detail`. Colour by kind / C / I / A, direction and SVG export are in the same menu.

**Isolate a selection.** With *Selecting a system shows only its parts* on, clicking a system, process, role, risk or cross-cutting concern redraws the diagram with only its parts, their hosts and zones, and (*with neighbours*) what they talk to directly. The banner at the top says what is shown; *show everything* or `Esc` brings the full picture back. Turn the option off to only highlight the parts in the full diagram instead.

The panels (Systems, Access, Cross-cutting, Legend) open from the rail on the left, so they do not cover the diagram unless you want them. Zoom buttons (−, +, fit) sit bottom right.

![simple display, isolated on WMS (new)](docs/isolate.png)

* **Layout**: zones are placed left to right (`⇢`) or top to bottom (`⇣`) **in the order they are declared**, e.g. Internet → DMZ → App → DB → Management. Connections against that order (outbound to the internet, monitoring scrapes …) are drawn backwards, with the arrowhead at the start of the line.
* **Pan**: drag the background or scroll with a trackpad. **Zoom**: mouse wheel or pinch, the −/+/⤢ buttons bottom right, `F` to fit.
* **Zoom levels**: *Zones* shows only zone-to-zone traffic, *Hosts* collapses hosts and clusters, *All* shows everything. Double-click any container to collapse or expand it. Edges are aggregated onto the visible parent.
* **Attack surface**: highlights everything reachable from the internet (🌐) and how many hops downstream (`+n`) each element is.
* **Click** an element, zone or edge for details: interfaces with the rules that open them, incoming and outgoing connections with the allowing rules, findings, metadata and links.
* **Systems panel**: click a system to isolate it (or highlight it, see above); **only** / **👁** filter the diagram (see *Layout hints and filters*). Elements show the systems they belong to in the sidebar.
* **Checks panel**: click a finding to jump to it. **Search** (`/`) by name, id, tag, tech, owner or IP.
* **Legend**: lists the edge colours and lets you filter by connection type. **Display → Export SVG** exports the current view.

## Project layout

```
landscape/          the example model (replace with yours)
schema/             JSON schema for editor support
src/model/          parser, resolver, checks, derived views (no browser deps; used by CLI, viewer and tests)
src/cli/check.ts    CI entry point
src/cli/rules.ts    required firewall flows (table / CSV)
src/cli/devices.ts  target configuration per device profile
src/cli/sync.ts     live status from GLPI / Prometheus / Alertmanager
src/sync/           API clients (GLPI REST, Prometheus, Alertmanager)
status/             live status written by npm run sync (demo data in this repo)
src/viewer/         React + SVG viewer, ELK for hierarchical layout
tests/              vitest
```

## Ideas / next steps

* Importers that generate `firewall.yaml` from the real firewall config (FortiGate, Palo Alto, Check Point, OPNsense/pfSense, iptables/nftables exports), so the checks compare **deployed** rules with the model.
* Intune compliance per device (Graph API) next to the GLPI inventory, so `device-baseline` can be checked per laptop and not only per profile.
* A timeline of past changes and incidents per element (from GLPI).
* Pinning boxes by drag and drop (saved to a `layout.yaml`), saved views per audience (ops, security, dev).
* Show diffs between git revisions in the viewer (what does this PR open up?).
