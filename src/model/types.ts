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
  | 'saas';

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

export interface ZoneSpec {
  id: string;
  name?: string;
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
  name?: string;
  kind?: ElementKind;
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
}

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
  cidrs: string[];
  vlan?: number;
  parent?: string;
  microsegmented: boolean;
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
}

export interface Element {
  id: string;
  name: string;
  kind: ElementKind;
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
  description?: string;
  data: string[];
  meta: Meta;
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
}

export interface Landscape {
  title: string;
  zones: Zone[];
  elements: Element[];
  connections: Connection[];
  firewall: FirewallRule[];
  policies: Policy[];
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
}
