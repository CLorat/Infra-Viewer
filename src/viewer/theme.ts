import type { ConnectionType, ElementKind, Exposure, Trust } from '../model/types';

export const CONNECTION_COLORS: Record<ConnectionType, string> = {
  sync: '#2563eb',
  async: '#7c3aed',
  data: '#0d9488',
  replication: '#0891b2',
  management: '#ea580c',
  monitoring: '#64748b',
  auth: '#ca8a04',
  dns: '#94a3b8',
  backup: '#4d7c0f',
};

export const CONNECTION_DASH: Partial<Record<ConnectionType, string>> = {
  async: '7 4',
  monitoring: '2 4',
  backup: '10 3 2 3',
  replication: '10 3 2 3',
};

export const CONNECTION_LABEL: Record<ConnectionType, string> = {
  sync: 'Sync request',
  async: 'Async / events',
  data: 'Data / file transfer',
  replication: 'Replication',
  management: 'Management / admin',
  monitoring: 'Monitoring',
  auth: 'Authentication',
  dns: 'DNS',
  backup: 'Backup',
};

export const TRUST_STYLE: Record<Trust, { stroke: string; fill: string; label: string }> = {
  untrusted: { stroke: '#dc2626', fill: '#fef2f2', label: 'untrusted' },
  partner: { stroke: '#d97706', fill: '#fffbeb', label: 'partner' },
  low: { stroke: '#ea580c', fill: '#fff7ed', label: 'low trust' },
  medium: { stroke: '#2563eb', fill: '#f5f8ff', label: 'medium trust' },
  high: { stroke: '#7c3aed', fill: '#f8f5ff', label: 'high trust' },
  restricted: { stroke: '#0f172a', fill: '#f4f4f5', label: 'restricted' },
};

export const EXPOSURE_STYLE: Record<Exposure, { color: string; label: string; icon: string }> = {
  public: { color: '#dc2626', label: 'public', icon: '🌐' },
  partner: { color: '#d97706', label: 'partner', icon: '🤝' },
  internal: { color: '#2563eb', label: 'internal', icon: '🏢' },
  private: { color: '#64748b', label: 'private', icon: '🔒' },
};

export const KIND_COLOR: Partial<Record<ElementKind, string>> = {
  person: '#0f766e',
  external: '#78716c',
  saas: '#78716c',
  database: '#7c3aed',
  queue: '#7c3aed',
  cache: '#7c3aed',
  storage: '#7c3aed',
  loadbalancer: '#ea580c',
  gateway: '#ea580c',
  firewall: '#dc2626',
  webapp: '#2563eb',
  service: '#2563eb',
  function: '#2563eb',
  host: '#334155',
  vm: '#475569',
  cluster: '#0369a1',
  namespace: '#0284c7',
  container: '#0284c7',
  system: '#475569',
  fileshare: '#b45309',
  directory: '#ca8a04',
  security: '#be123c',
  monitoring: '#0891b2',
  backup: '#4d7c0f',
  mail: '#0f766e',
  proxy: '#ea580c',
  router: '#334155',
  switch: '#334155',
  vpn: '#9333ea',
  printer: '#57534e',
  scanner: '#57534e',
  device: '#57534e',
  laptop: '#0f766e',
  desktop: '#0f766e',
  smartphone: '#0f766e',
  tablet: '#0f766e',
};

export const SEVERITY_COLOR = { error: '#dc2626', warning: '#d97706', info: '#0284c7' } as const;
export const SEVERITY_ICON = { error: '✖', warning: '▲', info: 'ℹ' } as const;
