// ---------------------------------------------------------------------------
// Source model: what people write in landscape/**/*.yaml
// ---------------------------------------------------------------------------

export type Trust = 'untrusted' | 'partner' | 'low' | 'medium' | 'high' | 'restricted';

export type Exposure = 'public' | 'partner' | 'internal' | 'private';

export type Protocol = 'tcp' | 'udp' | 'icmp' | 'any';

export type ElementKind =
  | 'person'
  | 'external'
  | 'system'
  | 'service'
  | 'webapp'
  | 'database'
  | 'queue'
  | 'cache'
  | 'storage'
  | 'loadbalancer'
  | 'gateway'
  | 'firewall'
  | 'host'
  | 'vm'
  | 'cluster'
  | 'namespace'
  | 'container'
  | 'function'
  | 'saas'
  | 'fileshare'
  | 'directory'
  | 'security'
  | 'monitoring'
  | 'backup'
  | 'mail'
  | 'proxy'
  | 'router'
  | 'switch'
  | 'vpn'
  | 'printer'
  | 'scanner'
  | 'device'
  | 'laptop'
  | 'desktop'
  | 'smartphone'
  | 'tablet';

export type ConnectionType =
  | 'sync' // request/response (HTTP, gRPC, SQL ...)
  | 'async' // messaging / events
  | 'data' // bulk data transfer, ETL, file transfer
  | 'replication' // DB / storage replication
  | 'management' // SSH, RDP, admin APIs
  | 'monitoring' // metrics, logs, traces
  | 'auth' // identity provider, LDAP, OIDC
  | 'dns'
  | 'backup';

export type Meta = Record<string, unknown>;

/**
 * Hints for the automatic layout. Nothing is placed by coordinates – the layout stays
 * automatic, these only steer it. Ids may be elements or zones.
 */
export interface LayoutHints {
  /** Place this after (right of, or below with ⇣) these elements / zones. */
  after?: string | string[];
  /** Place this before (left of, or above with ⇣) these elements / zones. */
  before?: string | string[];
  /** First or last column (row with ⇣) inside its container. */
  column?: 'first' | 'last';
  /** Start collapsed in the viewer (containers only). */
  collapsed?: boolean;
  /** Not drawn unless "show hidden" is on (systems: hidden until switched on). */
  hidden?: boolean;
}

/** Diagram-wide defaults (top level `diagram:` in any file). */
export interface DiagramSpec {
  direction?: 'right' | 'down';
  spacing?: 'compact' | 'normal' | 'wide';
  /** Default amount of detail in the viewer (each browser can change it). */
  detail?: 'simple' | 'detailed';
}

export interface ZoneSpec {
  id: string;
  layout?: LayoutHints;
  name?: string;
  /** Lucide icon name or image path. */
  icon?: string;
  trust?: Trust;
  /** Network ranges belonging to the zone. */
  cidrs?: string[];
  /** VLAN id (on-prem). */
  vlan?: number;
  /** Nested zones (e.g. VPC → subnet). */
  zones?: ZoneSpec[];
  parent?: string;
  /** If true, traffic *inside* the zone must also be allowed by firewall rules. */
  microsegmented?: boolean;
  description?: string;
  meta?: Meta;
}

export interface InterfaceSpec {
  id: string;
  name?: string;
  protocol?: Protocol;
  /** Single port, list of ports or "8000-8100". */
  port?: number | string | Array<number | string>;
  /** Application protocol: https, grpc, postgres, amqp, ssh ... */
  app?: string;
  exposure?: Exposure;
  /** Public DNS name / URL, if any. */
  endpoint?: string;
  description?: string;
  meta?: Meta;
}

export interface InlineConnectionSpec extends Omit<ConnectionSpec, 'from'> {
  from?: string;
}

export interface ElementSpec {
  id: string;
  layout?: LayoutHints;
  name?: string;
  kind?: ElementKind;
  /** Lucide icon name (e.g. "server-cog") or image path relative to the YAML file (vendor logo). */
  icon?: string;
  /** Opt in to cross-cutting aspects ("soc-logging") or out of them ("!soc-logging"). */
  aspects?: string[];
  /** Business systems this element is part of – may be several (a printer used by TMS and WMS). Inherited by children. */
  systems?: string[];
  /** Network zone the element lives in. Inherited from parent if omitted. */
  zone?: string;
  /** Element this one runs on / belongs to (host, cluster, system ...). */
  parent?: string;
  tech?: string;
  owner?: string;
  description?: string;
  ip?: string | string[];
  tags?: string[];
  interfaces?: InterfaceSpec[];
  children?: ElementSpec[];
  /** Outgoing connections declared inline ("from" is this element). */
  connections?: InlineConnectionSpec[];
  /** URL to repo, runbook, dashboard ... */
  links?: Record<string, string>;
  meta?: Meta;
  /** Override the inherited protection needs (only lowering needs `ciaReason`). */
  cia?: CiaSpec;
  ciaReason?: string;
  /** How the element survives the loss of one instance. */
  redundancy?: Redundancy;
  /** DNS / inventory host name (default: the id). Used to match GLPI assets and Prometheus targets. */
  hostname?: string;
  /** GLPI asset name(s) (e.g. the nodes of a cluster), or `false` if the element is not an inventoried asset. */
  inventory?: string | string[] | false;
  /** Prometheus `instance` value(s) (host or host:port), or `false` if not monitored by Prometheus. */
  monitor?: string | string[] | false;
}

export type Redundancy = 'none' | 'active-passive' | 'active-active' | 'cluster';

/** Protection needs (BSI style): normal < high < very-high. */
export type CiaLevel = 'normal' | 'high' | 'very-high';
export interface CiaSpec {
  c?: CiaLevel;
  i?: CiaLevel;
  a?: CiaLevel;
}

/** A business process. Its protection needs flow down to the systems it uses. */
export interface ProcessSpec {
  id: string;
  name?: string;
  description?: string;
  /** Business process owner. */
  owner?: string;
  /** Operating hours, e.g. "24x7", "Mon-Fri 06-22". */
  hours?: string;
  cia?: CiaSpec;
  /** Maximum tolerable downtime / data loss, e.g. "2h", "15m", "1d". */
  rto?: string;
  rpo?: string;
  systems?: string[];
  links?: Record<string, string>;
  meta?: Meta;
}

/** What people in a role may use. Membership lives in AD / Entra (`group`). */
export interface RoleSpec {
  id: string;
  name?: string;
  description?: string;
  /** AD / Entra group that grants the role. */
  group?: string;
  /** Admin roles: may only work from devices used exclusively by privileged roles. */
  privileged?: boolean;
  /** Device profiles people in this role work from. */
  profiles?: string[];
  /** "element:interface" or a connection without `from` (auth, encrypted, access …). */
  access?: Array<string | InlineConnectionSpec>;
  /** Software the role needs on its device (e.g. sap-gui). */
  software?: string[];
  meta?: Meta;
}

export type DeviceKind = 'laptop' | 'desktop' | 'smartphone' | 'tablet' | 'scanner' | 'device';

/**
 * A group of client devices configured the same way (Intune profile, VLAN, VPN pool).
 * Becomes an element in the diagram. Shared devices get their roles from the device.
 */
export interface DeviceProfileSpec {
  id: string;
  name?: string;
  kind?: DeviceKind;
  description?: string;
  /** On-site network. */
  zone?: string;
  ip?: string | string[];
  count?: number;
  /** Shared devices (warehouse PCs, kiosks): the role belongs to the device, not the user. */
  shared?: boolean;
  /** Roles of a shared device (personal devices get theirs from `roles[].profiles`). */
  roles?: string[];
  managedBy?: string;
  /** Security controls enforced today, e.g. by Intune. Compared with the required baseline. */
  controls?: string[];
  owner?: string;
  links?: Record<string, string>;
  meta?: Meta;
  /** Which GLPI computers belong to this profile. All given criteria must match. */
  inventory?: InventoryMatchSpec;
}

export interface InventoryMatchSpec {
  /** GLPI type (Computer type, e.g. "Laptop"). */
  type?: string | string[];
  /** GLPI group of the device. */
  group?: string | string[];
  /** Regular expression on the asset name, e.g. "^WH-PC-". */
  name?: string;
  itemtype?: string | string[];
}

export interface VpnPoolSpec {
  profile: string;
  cidr: string;
  /** Zone id for the pool (default "<vpn>-<profile>"). */
  zone?: string;
}

export interface VpnSiteSpec {
  /** Firewall / VPN gateway element of this side. */
  gateway: string;
  /** Zones behind this gateway. */
  zones: string[];
  /** Traffic selectors (encryption domain). */
  networks: string[];
}

export interface VpnSpec {
  id: string;
  name?: string;
  type: 'site-to-site' | 'point-to-site';
  /** IKE version and proposal, e.g. ikev2 / "aes256gcm-prfsha384-ecp384". */
  ike?: string;
  proposal?: string;
  /** point-to-site: gateway element, client authentication and address pools per device profile. */
  gateway?: string;
  auth?: string[];
  trust?: Trust;
  pools?: VpnPoolSpec[];
  /** site-to-site: the two sides. */
  sites?: VpnSiteSpec[];
  description?: string;
  meta?: Meta;
}

export type RiskStatus = 'open' | 'mitigating' | 'accepted' | 'closed';

/** Which findings a risk covers. All given criteria must match. */
export interface RiskMatchSpec {
  code?: string | string[];
  /** Ids that must all appear in the finding's refs (element, connection, rule …). */
  refs?: string[];
  from?: string;
  to?: string;
  /** Substring of the finding message. */
  message?: string;
}

/**
 * A risk in the register. Detected findings stay problems until a risk covering
 * them is accepted – with owner, reason and an expiry date.
 */
export interface RiskSpec {
  id: string;
  title: string;
  description?: string;
  /** Who decides – usually the business / system owner. */
  owner?: string;
  status?: RiskStatus;
  /** Findings this risk is about. Omit for risks the tool cannot detect. */
  covers?: RiskMatchSpec | RiskMatchSpec[];
  /** For manual risks: what is affected (used for the rating and the viewer). */
  systems?: string[];
  elements?: string[];
  /** Manual rating (else derived from the covered findings). */
  level?: RiskLevel;
  acceptedBy?: string;
  acceptedOn?: string;
  /** Acceptance expires – then it is a problem again. */
  until?: string;
  reason?: string;
  /** What is done about it (and the change ticket, e.g. a GLPI change). */
  treatment?: string;
  change?: string;
  meta?: Meta;
}

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

export interface ConnectionSpec {
  id?: string;
  from: string;
  /** "element" or "element:interface". */
  to: string;
  type?: ConnectionType;
  /** Override protocol/port when target has no interface defined. */
  protocol?: Protocol;
  port?: number | string;
  app?: string;
  encrypted?: boolean;
  auth?: string;
  /** For file shares, databases …: what the client does. */
  access?: Access;
  description?: string;
  /** Data classification travelling over this connection. */
  data?: string[];
  meta?: Meta;
}

export interface FirewallRuleSpec {
  id: string;
  /** Firewall device enforcing the rule (element id or free text). */
  device?: string;
  /** zone id | element id | CIDR | "any" (or a list of those). */
  from: string | string[];
  to: string | string[];
  protocol?: Protocol;
  ports?: number | string | Array<number | string>;
  action?: 'allow' | 'deny';
  comment?: string;
  /** Ticket / change reference. */
  ticket?: string;
  meta?: Meta;
}

export type Access = 'read' | 'write' | 'read-write';

/** Selects elements. All given criteria must match; `ids` always match; `exclude` always wins. */
export interface SelectorSpec {
  ids?: string[];
  kinds?: ElementKind[];
  zones?: string[];
  tags?: string[];
  /** Elements running on (anywhere below) one of these elements. */
  runsOn?: string[];
  /** Elements belonging to one of these systems. */
  systems?: string[];
  exclude?: string[];
}

/**
 * A cross-cutting concern (SOC log forwarding, EDR, AD membership, monitoring, backup …).
 * Every member gets a generated connection to/from the aspect's target, which is then
 * checked against the firewall like any other connection.
 */
export interface AspectSpec {
  id: string;
  name?: string;
  description?: string;
  icon?: string;
  color?: string;
  /** "element:interface". Omit for coverage-only aspects. */
  target?: string;
  /** push: member → target (agents, log shipping) · pull: target → member (scraping, scanning). */
  direction?: 'push' | 'pull';
  /** For pull: interface added to every member (e.g. node-exporter on 9100). */
  interface?: InterfaceSpec;
  type?: ConnectionType;
  encrypted?: boolean;
  auth?: string;
  members: SelectorSpec;
  /** Who should be a member – elements matched here but not members are reported as gaps. */
  expect?: SelectorSpec;
  severity?: Severity;
}

/** A business / application system (TMS, WMS, Webshop …). Membership is declared on elements. */
export interface SystemSpec {
  id: string;
  /** Only `hidden` is used: the system's parts start hidden in the viewer. */
  layout?: Pick<LayoutHints, 'hidden'>;
  name?: string;
  description?: string;
  owner?: string;
  icon?: string;
  color?: string;
  criticality?: 'low' | 'medium' | 'high' | 'critical';
  /** Raise (or, with ciaReason, lower) what the processes demand. */
  cia?: CiaSpec;
  ciaReason?: string;
  links?: Record<string, string>;
  meta?: Meta;
}

export interface PolicySpec {
  id: string;
  description?: string;
  severity?: Severity;
  /** Traffic matching from → to is forbidden (by connection *and* firewall rule). */
  deny?: { from: string | string[]; to: string | string[]; ports?: number | string | Array<number | string> };
  /** Connections matching from → to must be encrypted. */
  requireEncryption?: { from?: string | string[]; to?: string | string[] };
}

export interface LandscapeFile {
  title?: string;
  zones?: ZoneSpec[];
  elements?: ElementSpec[];
  connections?: ConnectionSpec[];
  firewall?: FirewallRuleSpec[];
  policies?: PolicySpec[];
  aspects?: AspectSpec[];
  systems?: SystemSpec[];
  processes?: ProcessSpec[];
  risks?: RiskSpec[];
  roles?: RoleSpec[];
  profiles?: DeviceProfileSpec[];
  vpns?: VpnSpec[];
  /** Required device controls per protection level the device can reach. */
  baselines?: Partial<Record<CiaLevel, string[]>>;
  /** Where live data comes from (GLPI, Prometheus, Alertmanager, Grafana). No secrets here. */
  integrations?: IntegrationsSpec;
  diagram?: DiagramSpec;
}

export interface IntegrationsSpec {
  glpi?: {
    url: string;
    /** Asset types to read (default Computer, NetworkEquipment, Printer, Peripheral, Phone). */
    itemtypes?: string[];
    /** Asset states that mean "not in service" (regular expression, default retired|decommission|scrap|stock|broken). */
    inactiveStates?: string;
    /** Report assets whose last inventory is older than this (days, default 30). */
    staleDays?: number;
    /** Status older than this is reported as stale (hours, default 24). */
    maxAgeHours?: number;
  };
  prometheus?: {
    url: string;
    /** Label that names the host (default "instance"). */
    instanceLabel?: string;
    /** Status older than this is reported as stale (minutes, default 30). */
    maxAgeMinutes?: number;
  };
  alertmanager?: { url: string };
  grafana?: {
    url: string;
    /**
     * Dashboard path per element kind (or "default"), with placeholders
     * {id} {name} {host} {ip} {instance}, e.g. "/d/node/node-exporter?var-instance={host}:9100".
     */
    dashboards?: Record<string, string>;
  };
}

// ---------------------------------------------------------------------------
// Live status: written by `npm run sync` (GLPI = inventory, Prometheus = health).
// Not intent – lives in status/*.json, never in the YAML.
// ---------------------------------------------------------------------------

export interface InventoryAsset {
  itemtype: string;
  id: number;
  name: string;
  serial?: string;
  type?: string;
  model?: string;
  manufacturer?: string;
  state?: string;
  location?: string;
  user?: string;
  group?: string;
  os?: string;
  ips: string[];
  lastInventory?: string;
  url?: string;
}

export type TicketKind = 'change' | 'problem' | 'incident';

export interface Ticket {
  kind: TicketKind;
  id: number;
  /** "CHG-1234", "PRB-12" … */
  ref: string;
  title: string;
  status: string;
  open: boolean;
  priority?: number;
  date?: string;
  due?: string;
  solved?: string;
  url?: string;
  items: Array<{ itemtype: string; id: number }>;
}

export interface GlpiStatus {
  fetchedAt: string;
  url?: string;
  /** Example data – never reported as stale. */
  demo?: boolean;
  assets: InventoryAsset[];
  tickets: Ticket[];
}

export interface MonitorTarget {
  job: string;
  instance: string;
  health: 'up' | 'down' | 'unknown';
  lastError?: string;
  lastScrape?: string;
  scrapeUrl?: string;
  labels: Record<string, string>;
}

export interface MonitorAlert {
  name: string;
  severity?: string;
  state: 'firing' | 'pending' | 'suppressed';
  summary?: string;
  startsAt?: string;
  labels: Record<string, string>;
  url?: string;
}

export interface MonitoringStatus {
  fetchedAt: string;
  prometheus?: string;
  alertmanager?: string;
  demo?: boolean;
  targets: MonitorTarget[];
  alerts: MonitorAlert[];
}

export interface Status {
  glpi?: GlpiStatus;
  monitoring?: MonitoringStatus;
}

/** Live status matched to the model. Numbers are indices into the status arrays. */
export interface ElementOps {
  assets: number[];
  targets: number[];
  alerts: number[];
  tickets: number[];
  /** Prometheus health of the element's targets. */
  health?: 'up' | 'down' | 'partial';
}

export interface OpsInfo extends Status {
  byElement: Record<string, ElementOps>;
  /** Alerts labelled with a system (label "system"). */
  bySystem: Record<string, number[]>;
  /** GLPI computers matched to a device profile. */
  byProfile: Record<string, number[]>;
  unmatched: { assets: number[]; targets: number[]; alerts: number[]; tickets: number[] };
  /** Age of each source in minutes, relative to the analysis date. */
  age: { glpi?: number; monitoring?: number };
}

// ---------------------------------------------------------------------------
// Resolved model: flattened, indexed, with inherited values filled in.
// ---------------------------------------------------------------------------

export type Severity = 'error' | 'warning' | 'info';

export interface SourceRef {
  file: string;
}

export interface PortRange {
  from: number;
  to: number;
}

export interface Zone {
  id: string;
  name: string;
  trust: Trust;
  icon?: string;
  cidrs: string[];
  vlan?: number;
  parent?: string;
  microsegmented: boolean;
  layout?: Layout;
  /** Set by derived views (system groups) – overrides the trust styling. */
  display?: { color: string; subtitle: string; systems: string[] };
  description?: string;
  meta: Meta;
  source: SourceRef;
}

export interface Interface {
  id: string;
  name: string;
  protocol: Protocol;
  ports: PortRange[];
  app?: string;
  exposure: Exposure;
  endpoint?: string;
  description?: string;
  meta: Meta;
  /** Set when the interface was added by an aspect. */
  aspect?: string;
}

export interface Element {
  id: string;
  name: string;
  kind: ElementKind;
  icon?: string;
  /** Explicit aspect opt-ins / opt-outs ("!id"). */
  aspectRefs: string[];
  /** Systems (own or inherited from the parent). */
  systems: string[];
  zone?: string;
  parent?: string;
  tech?: string;
  owner?: string;
  description?: string;
  ips: string[];
  tags: string[];
  interfaces: Interface[];
  links: Record<string, string>;
  meta: Meta;
  source: SourceRef;
  redundancy?: Redundancy;
  ciaOverride?: CiaSpec;
  ciaReason?: string;
  /** Effective protection needs (from systems, things running on it, overrides). */
  cia?: Cia;
  /** Set when the element represents a device profile (and its VPN pool, if `vpn`). */
  profile?: string;
  vpn?: string;
  layout?: Layout;
  hostname?: string;
  inventory?: string[] | false;
  monitor?: string[] | false;
}

export interface Layout {
  after: string[];
  before: string[];
  column?: 'first' | 'last';
  collapsed?: boolean;
  hidden?: boolean;
}

export interface Role {
  id: string;
  name: string;
  description?: string;
  group?: string;
  privileged: boolean;
  /** Profiles people in the role work from (incl. shared devices that carry the role). */
  profiles: string[];
  /** "element:interface" (or element) targets. */
  access: string[];
  software: string[];
  /** Generated connections. */
  connections: string[];
  meta: Meta;
  source: SourceRef;
}

export interface DeviceProfile {
  id: string;
  name: string;
  kind: DeviceKind;
  description?: string;
  shared: boolean;
  roles: string[];
  count?: number;
  managedBy?: string;
  controls: string[];
  /** Diagram elements: on-site and one per VPN pool. */
  elements: string[];
  /** Computed: highest C/I of what its roles can reach, and why. */
  level?: CiaLevel;
  levelWhy?: string;
  required: string[];
  missing: string[];
  software: string[];
  inventory?: InventoryMatchSpec;
  source: SourceRef;
}

export interface Vpn {
  id: string;
  name: string;
  type: 'site-to-site' | 'point-to-site';
  ike?: string;
  proposal?: string;
  gateway?: string;
  auth: string[];
  pools: Array<{ profile: string; cidr: string; zone: string; element: string }>;
  sites: VpnSiteSpec[];
  description?: string;
  meta: Meta;
  source: SourceRef;
}

export type CiaDim = 'c' | 'i' | 'a';
/** Effective protection needs with an explanation per dimension. */
export interface Cia {
  c: CiaLevel;
  i: CiaLevel;
  a: CiaLevel;
  /** Where each value comes from, e.g. ["process:outbound-shipping", "system:wms-new"]. */
  why: Record<CiaDim, string[]>;
}

export interface Process {
  id: string;
  name: string;
  description?: string;
  owner?: string;
  hours?: string;
  cia: Cia;
  rto?: string;
  rpo?: string;
  systems: string[];
  links: Record<string, string>;
  meta: Meta;
  source: SourceRef;
}

export interface Risk {
  id: string;
  title: string;
  description?: string;
  owner?: string;
  status: RiskStatus;
  covers: RiskMatchSpec[];
  systems: string[];
  elements: string[];
  /** Manual level, or the highest level of the covered findings. */
  level: RiskLevel;
  acceptedBy?: string;
  acceptedOn?: string;
  until?: string;
  reason?: string;
  treatment?: string;
  change?: string;
  meta: Meta;
  source: SourceRef;
  /** Computed: accepted and not expired. */
  accepted: boolean;
  expired: boolean;
  /** Days until the acceptance expires (negative = expired). */
  daysLeft?: number;
  /** Keys of the findings it covers. */
  findings: string[];
}

export interface Connection {
  id: string;
  from: string;
  to: string;
  toInterface?: string;
  type: ConnectionType;
  protocol: Protocol;
  ports: PortRange[];
  app?: string;
  encrypted?: boolean;
  auth?: string;
  access?: Access;
  description?: string;
  data: string[];
  meta: Meta;
  source: SourceRef;
  /** Set when generated by a cross-cutting aspect. */
  aspect?: string;
}

export interface System {
  id: string;
  name: string;
  description?: string;
  owner?: string;
  icon?: string;
  color: string;
  criticality?: string;
  links: Record<string, string>;
  meta: Meta;
  members: string[];
  source: SourceRef;
  ciaOverride?: CiaSpec;
  ciaReason?: string;
  /** Effective protection needs (processes + own values). */
  cia: Cia;
  processes: string[];
  hidden?: boolean;
  /** Strictest RTO / RPO of its processes. */
  rto?: string;
  rpo?: string;
}

export interface Aspect {
  id: string;
  name: string;
  description?: string;
  icon?: string;
  color: string;
  target?: string;
  targetInterface?: string;
  direction: 'push' | 'pull';
  type: ConnectionType;
  members: string[];
  expected: string[];
  gaps: string[];
  severity: Severity;
  source: SourceRef;
}

export interface FirewallRule {
  id: string;
  device?: string;
  from: string[];
  to: string[];
  protocol: Protocol;
  /** Empty = any port. */
  ports: PortRange[];
  action: 'allow' | 'deny';
  comment?: string;
  ticket?: string;
  meta: Meta;
  source: SourceRef;
}

export interface Policy {
  id: string;
  description?: string;
  severity: Severity;
  deny?: { from: string[]; to: string[]; ports: PortRange[] };
  requireEncryption?: { from: string[]; to: string[] };
  source: SourceRef;
}

export interface Finding {
  severity: Severity;
  code: string;
  message: string;
  /** Element / connection / rule / zone ids the finding is about. */
  refs: string[];
  file?: string;
  /** Stable fingerprint: code + refs. Used to match risks. */
  key?: string;
  /** Risk rating from severity, exposure and the protection needs of what is affected. */
  rating?: { level: RiskLevel; impact: CiaLevel; dims: CiaDim[] };
  /** Risk in the register covering this finding. */
  risk?: string;
  /** Covered by an accepted, unexpired risk – not counted as a problem. */
  accepted?: boolean;
}

export interface Landscape {
  title: string;
  zones: Zone[];
  elements: Element[];
  connections: Connection[];
  firewall: FirewallRule[];
  policies: Policy[];
  aspects: Aspect[];
  systems: System[];
  processes: Process[];
  risks: Risk[];
  roles: Role[];
  profiles: DeviceProfile[];
  vpns: Vpn[];
  baselines: Partial<Record<CiaLevel, string[]>>;
  integrations: IntegrationsSpec;
  diagram: DiagramSpec;
}

export interface Reachability {
  /** element:interface → list of rules + sources that allow traffic to it. */
  interfaceId: string;
  element: string;
  ruleId: string;
  sources: string[];
  fromUntrusted: boolean;
}

export interface Analysis {
  landscape: Landscape;
  findings: Finding[];
  /** connection id → firewall rule ids that permit it (empty if intra-zone and not required). */
  connectionRules: Record<string, string[]>;
  /** connection id → whether it crosses a filtered boundary. */
  connectionFiltered: Record<string, boolean>;
  /** rule id → connection ids it is used by. */
  ruleUsage: Record<string, string[]>;
  /** element ids reachable (via firewall-allowed paths) from untrusted zones. */
  exposed: Record<string, { viaRules: string[]; interfaces: string[] }>;
  reachability: Reachability[];
  /** Date the analysis was made (risk expiry is relative to it), YYYY-MM-DD. */
  asOf?: string;
  /** Live status (GLPI, Prometheus) matched to the model, if a status was loaded. */
  ops?: OpsInfo;
  /** Present on derived views (systems / servers). */
  view?: ViewInfo;
}

/** A server-to-server flow the firewall has to allow – derived from component connections. */
export interface RequiredFlow {
  id: string;
  from: string;
  to: string;
  fromZone?: string;
  toZone?: string;
  /** Addresses as the firewall sees them (element IPs, else zone CIDRs). */
  sources: string[];
  destinations: string[];
  protocol: Protocol;
  ports: PortRange[];
  apps: string[];
  /** Component connections that need this flow. */
  via: string[];
  filtered: boolean;
  status: 'allowed' | 'missing' | 'denied' | 'unfiltered';
  rules: string[];
}

export interface ViewInfo {
  kind: 'systems' | 'servers';
  /** original element id → node id in this view. */
  map: Record<string, string>;
  flows?: RequiredFlow[];
  /** server view: endpoint → components hosted on it. */
  hosted?: Record<string, Array<{ id: string; name: string; kind: ElementKind; systems: string[] }>>;
}
