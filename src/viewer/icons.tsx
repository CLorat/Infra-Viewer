import { icons, type LucideIcon } from 'lucide-react';
import type { ElementKind, Trust } from '../model/types';

/** Default icon per element kind (Lucide names, https://lucide.dev/icons). */
export const KIND_ICON: Record<ElementKind, string> = {
  person: 'user',
  external: 'building',
  system: 'layout-grid',
  service: 'cog',
  webapp: 'app-window',
  database: 'database',
  queue: 'messages-square',
  cache: 'zap',
  storage: 'hard-drive',
  loadbalancer: 'scale',
  gateway: 'door-open',
  firewall: 'brick-wall',
  host: 'server',
  vm: 'monitor',
  cluster: 'boxes',
  namespace: 'package',
  container: 'container',
  function: 'square-function',
  saas: 'cloud',
  fileshare: 'folder-open',
  directory: 'key-round',
  security: 'radar',
  monitoring: 'activity',
  backup: 'archive',
  mail: 'mail',
  proxy: 'arrow-left-right',
  router: 'router',
  switch: 'network',
  vpn: 'lock',
  printer: 'printer',
  scanner: 'scan-barcode',
  device: 'cpu',
  laptop: 'laptop',
  desktop: 'monitor',
  smartphone: 'smartphone',
  tablet: 'tablet',
};

export const TRUST_ICON: Record<Trust, string> = {
  untrusted: 'globe',
  partner: 'handshake',
  low: 'shield',
  medium: 'shield',
  high: 'shield-check',
  restricted: 'lock',
};

const pascal = (s: string) =>
  s
    .split(/[-_\s]+/)
    .filter(Boolean)
    .map((p) => p[0].toUpperCase() + p.slice(1))
    .join('');

const isImage = (s: string) => /^(data:|https?:|\.{0,2}\/)/.test(s) || /\.(svg|png|jpe?g|gif|webp)$/i.test(s);

export function lucide(name: string | undefined): LucideIcon | undefined {
  if (!name) return undefined;
  return (icons as Record<string, LucideIcon>)[pascal(name)] ?? (icons as Record<string, LucideIcon>)[name];
}

/** Renders a Lucide icon by name or an image (data URI / URL) inside an SVG. */
export function SvgIcon({ name, fallback, x, y, size, color }: { name?: string; fallback?: string; x: number; y: number; size: number; color: string }) {
  if (name && isImage(name)) return <image href={name} x={x} y={y} width={size} height={size} preserveAspectRatio="xMidYMid meet" />;
  const I = lucide(name) ?? lucide(fallback) ?? icons.Box;
  return <I x={x} y={y} width={size} height={size} color={color} strokeWidth={2} absoluteStrokeWidth />;
}

/** Coloured rounded tile with a white icon – the main visual cue for an element's kind. */
export function IconTile({ name, fallback, x, y, size, color }: { name?: string; fallback?: string; x: number; y: number; size: number; color: string }) {
  const image = name && isImage(name);
  return (
    <g className="icon-tile">
      <rect x={x} y={y} width={size} height={size} rx={size * 0.24} fill={image ? '#fff' : color} stroke={image ? color : 'none'} />
      <SvgIcon name={name} fallback={fallback} x={x + size * 0.18} y={y + size * 0.18} size={size * 0.64} color="#fff" />
    </g>
  );
}

/** Same, for HTML (sidebar, legend). */
export function HtmlIcon({ name, fallback, size = 16, color = 'currentColor', tile }: { name?: string; fallback?: string; size?: number; color?: string; tile?: boolean }) {
  if (name && isImage(name)) return <img src={name} width={size} height={size} style={{ verticalAlign: 'middle', objectFit: 'contain' }} />;
  const I = lucide(name) ?? lucide(fallback) ?? icons.Box;
  if (tile)
    return (
      <span className="html-tile" style={{ background: color, width: size + 10, height: size + 10 }}>
        <I size={size} color="#fff" />
      </span>
    );
  return <I size={size} color={color} style={{ verticalAlign: 'middle' }} />;
}
