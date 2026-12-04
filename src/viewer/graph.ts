import ELK from 'elkjs/lib/elk.bundled.js';
import type { ElkExtendedEdge, ElkNode } from 'elkjs/lib/elk-api';
import { formatPorts } from '../model/net';
import type { Analysis, Aspect, Connection, ConnectionType, Element, Zone } from '../model/types';

// ---------------------------------------------------------------------------
// Visual tree: zones contain zones and elements, elements contain the elements
// running on them (as long as they stay in the same network zone).
// ---------------------------------------------------------------------------

export const ROOT = '__root__';

export interface TreeNode {
  id: string;
  kind: 'zone' | 'element';
  parent: string; // ROOT for top level
  children: string[];
  depth: number;
  zone?: Zone;
  element?: Element;
}

/** Which systems are shown: `only` (if not empty) wins over `hidden`. */
export interface SystemFilter {
  hidden: Set<string>;
  only: Set<string>;
  /** With `only`: also show the direct neighbours of the selected systems. */
  neighbours: boolean;
  /** Show elements marked `layout: { hidden: true }`. */
  showHidden: boolean;
  /** Isolated focus (a selected system, process, role, risk …): only these (+ neighbours). Wins over only / hidden. */
  focus?: Set<string> | null;
}

/** Elements to draw, or null when nothing is filtered. Hosts of visible elements are kept by buildTree. */
export function visibleElements(a: Analysis, f: SystemFilter): Set<string> | null {
  const els = a.landscape.elements;
  const marked = els.some((e) => e.layout?.hidden);
  const focus = f.focus?.size ? f.focus : null;
  if (!focus && !f.only.size && !f.hidden.size && (f.showHidden || !marked)) return null;
  const vis = new Set<string>();
  const allowed = (e: Element) => f.showHidden || !e.layout?.hidden || !!focus?.has(e.id);
  for (const e of els) {
    if (!allowed(e)) continue;
    if (focus) {
      if (focus.has(e.id)) vis.add(e.id);
    } else if (f.only.size ? e.systems.some((s) => f.only.has(s)) : !(e.systems.length && e.systems.every((s) => f.hidden.has(s)))) vis.add(e.id);
  }
  if ((focus || f.only.size) && f.neighbours) {
    const byId = new Map(els.map((e) => [e.id, e]));
    const extra = new Set<string>();
    for (const c of a.landscape.connections) {
      if (c.aspect) continue;
      for (const [x, y] of [
        [c.from, c.to],
        [c.to, c.from],
      ]) {
        const other = byId.get(y);
        if (vis.has(x) && other && allowed(other) && !other.systems.some((s) => f.hidden.has(s))) extra.add(y);
      }
    }
    extra.forEach((id) => vis.add(id));
  }
  return vis;
}

export function buildTree(a: Analysis, visible: Set<string> | null = null): Map<string, TreeNode> {
  const { zones, connections } = a.landscape;
  const tree = new Map<string, TreeNode>();
  tree.set(ROOT, { id: ROOT, kind: 'zone', parent: '', children: [], depth: -1 });
  const elById = new Map(a.landscape.elements.map((e) => [e.id, e]));
  const zoneIds = new Set(zones.map((z) => z.id));
  // keep what runs a visible element (host, cluster …) so it has somewhere to sit
  let keep: Set<string> | null = null;
  if (visible) {
    keep = new Set<string>();
    for (const id of visible) {
      let e = elById.get(id);
      for (let n = 0; e && n < 64 && !keep.has(e.id); n++) {
        keep.add(e.id);
        e = e.parent ? elById.get(e.parent) : undefined;
      }
    }
  }
  const elements = keep ? a.landscape.elements.filter((e) => keep!.has(e.id)) : a.landscape.elements;

  for (const z of zones) {
    tree.set(z.id, { id: z.id, kind: 'zone', parent: z.parent && zoneIds.has(z.parent) ? z.parent : ROOT, children: [], depth: 0, zone: z });
  }
  for (const e of elements) {
    const p = e.parent ? elById.get(e.parent) : undefined;
    const parent = p && p.zone === e.zone ? p.id : e.zone ?? ROOT;
    tree.set(e.id, { id: e.id, kind: 'element', parent, children: [], depth: 0, element: e });
  }
  for (const n of tree.values()) if (n.id !== ROOT) tree.get(n.parent)?.children.push(n.id);

  // Drop purely logical groupings that ended up empty (e.g. a "system" whose
  // parts all live in other zones) and have no connections of their own.
  const connected = new Set(connections.flatMap((c) => [c.from, c.to]));
  for (const n of [...tree.values()]) {
    if (n.kind === 'element' && n.children.length === 0 && !n.element!.zone && !connected.has(n.id)) {
      tree.delete(n.id);
      const p = tree.get(n.parent);
      if (p) p.children = p.children.filter((c) => c !== n.id);
    }
  }
  // when filtering, zones left without anything in them disappear too
  if (keep) {
    const empty = (id: string): boolean => {
      const n = tree.get(id)!;
      n.children = n.children.filter((c) => !(tree.get(c)!.kind === 'zone' && empty(c)));
      return n.kind === 'zone' && n.children.length === 0;
    };
    empty(ROOT);
    const reachable = new Set<string>();
    const walk = (id: string) => {
      reachable.add(id);
      tree.get(id)!.children.forEach(walk);
    };
    walk(ROOT);
    for (const id of [...tree.keys()]) if (!reachable.has(id)) tree.delete(id);
  }
  const setDepth = (id: string, d: number) => {
    const n = tree.get(id)!;
    n.depth = d;
    n.children.forEach((c) => setDepth(c, d + 1));
  };
  setDepth(ROOT, -1);
  return tree;
}

export function ancestors(tree: Map<string, TreeNode>, id: string): string[] {
  const out: string[] = [];
  let n = tree.get(id);
  while (n && n.parent && n.parent !== ROOT) {
    out.push(n.parent);
    n = tree.get(n.parent);
  }
  return out;
}

/** The node that represents `id` on screen, given the set of collapsed containers. */
export function representative(tree: Map<string, TreeNode>, collapsed: Set<string>, id: string): string {
  let rep = id;
  for (const a of ancestors(tree, id)) if (collapsed.has(a)) rep = a;
  return rep;
}

export function countDescendants(tree: Map<string, TreeNode>, id: string): number {
  const n = tree.get(id);
  if (!n) return 0;
  return n.children.reduce((s, c) => s + 1 + countDescendants(tree, c), 0);
}

// ---------------------------------------------------------------------------
// ELK layout
// ---------------------------------------------------------------------------

export const NODE_W = 220;
/** A collapsed system in the systems view: a C4-style box with name and description. */
export const SYSTEM_BOX_W = 250;
export const SYSTEM_BOX_H = 112;
export const HEADER_H = 46;
export const ROW_H = 18;
export const ZONE_HEADER = 34;
export const BADGE_H = 22;

/** Interfaces drawn on the node (aspect-generated ones are only listed in the sidebar). */
export const visibleInterfaces = (e: Element, show = true) => (show ? e.interfaces.filter((i) => !i.aspect) : []);

export interface AspectBadge {
  aspect: Aspect;
  gap: boolean;
}

export function aspectBadges(a: Analysis): Map<string, AspectBadge[]> {
  const out = new Map<string, AspectBadge[]>();
  const push = (id: string, b: AspectBadge) => {
    if (!out.has(id)) out.set(id, []);
    out.get(id)!.push(b);
  };
  for (const asp of a.landscape.aspects ?? []) {
    asp.members.forEach((m) => push(m, { aspect: asp, gap: false }));
    asp.gaps.forEach((g) => push(g, { aspect: asp, gap: true }));
  }
  return out;
}

export interface EdgeInfo {
  id: string;
  source: string;
  target: string;
  targetPort?: string;
  /** Laid out target → source, because the flow goes against the declared zone order. */
  reversed: boolean;
  connections: Connection[];
  types: ConnectionType[];
  label: string;
}

export interface ViewState {
  collapsed: Set<string>;
  types: Set<ConnectionType>;
  /** Cross-cutting aspects whose generated connections are drawn. */
  aspects: Set<string>;
  direction: 'RIGHT' | 'DOWN';
  spacing?: 'compact' | 'normal' | 'wide';
  /** Presentation (default: all shown). */
  interfaces?: boolean;
  edgeLabels?: boolean;
  aspectBadges?: boolean;
}

const elk = new ELK();

const textWidth = (s: string, px = 6.4) => Math.ceil(s.length * px) + 8;

export function edgeLabel(cs: Connection[]): string {
  if (cs.length === 1) {
    const c = cs[0];
    const port = c.ports.length ? formatPorts(c.ports) : '';
    return [c.app ?? c.protocol, port].filter(Boolean).join(':');
  }
  const ports = [...new Set(cs.map((c) => formatPorts(c.ports)))];
  return ports.length <= 2 ? `${cs.length}× :${ports.join(',')}` : `${cs.length} connections`;
}

/**
 * Zones are laid out left → right (or top → bottom) in the order they are declared.
 * Returns the position of every zone in a depth-first walk of the zone tree.
 */
export function zoneRanks(a: Analysis): Map<string, number> {
  const ranks = new Map<string, number>();
  const zones = a.landscape.zones;
  const walk = (parent: string | undefined) => {
    for (const z of zones.filter((x) => x.parent === parent)) {
      ranks.set(z.id, ranks.size);
      walk(z.id);
    }
  };
  walk(undefined);
  for (const z of zones) if (!ranks.has(z.id)) ranks.set(z.id, ranks.size);
  return ranks;
}

export function buildEdges(a: Analysis, tree: Map<string, TreeNode>, view: ViewState): EdgeInfo[] {
  const groups = new Map<string, EdgeInfo>();
  const ranks = zoneRanks(a);
  const rankOf = (id: string) => {
    const n = tree.get(id);
    const z = n?.kind === 'zone' ? id : n?.element?.zone;
    return z !== undefined ? ranks.get(z) ?? -1 : -1;
  };
  for (const c of a.landscape.connections) {
    if (c.aspect ? !view.aspects.has(c.aspect) : !view.types.has(c.type)) continue;
    if (!tree.has(c.from) || !tree.has(c.to)) continue;
    const s = representative(tree, view.collapsed, c.from);
    const t = representative(tree, view.collapsed, c.to);
    if (s === t) continue;
    if (ancestors(tree, s).includes(t) || ancestors(tree, t).includes(s)) continue;
    const rs = rankOf(s);
    const rt = rankOf(t);
    const reversed = rs >= 0 && rt >= 0 && rs > rt;
    // reversed edges attach to the node, not the (west-side) interface port
    const port = view.interfaces !== false && !reversed && t === c.to && c.toInterface ? `${c.to}::${c.toInterface}` : undefined;
    const key = `${s}|${t}|${port ?? ''}`;
    let g = groups.get(key);
    if (!g) {
      g = { id: `e${groups.size}`, source: s, target: t, targetPort: port, reversed, connections: [], types: [], label: '' };
      groups.set(key, g);
    }
    g.connections.push(c);
    if (!g.types.includes(c.type)) g.types.push(c.type);
  }
  for (const g of groups.values()) g.label = edgeLabel(g.connections);
  return [...groups.values()];
}

export async function layout(a: Analysis, tree: Map<string, TreeNode>, view: ViewState, edges: EdgeInfo[]): Promise<ElkNode> {
  const badges = aspectBadges(a);
  const column = (id: string): Record<string, string> => {
    const n = tree.get(id)!;
    const c = (n.element ?? n.zone)?.layout?.column;
    return c ? { 'elk.layered.layering.layerConstraint': c === 'first' ? 'FIRST' : 'LAST' } : {};
  };
  const toElk = (id: string): ElkNode => {
    const n = tree.get(id)!;
    const isCollapsed = view.collapsed.has(id);
    const showChildren = n.children.length > 0 && !isCollapsed;
    const ifaces = n.element ? visibleInterfaces(n.element, view.interfaces !== false) : [];
    const badgeH = view.aspectBadges !== false && badges.has(id) ? BADGE_H : 0;
    const ports = ifaces.map((i, idx) => ({
      id: `${id}::${i.id}`,
      width: 8,
      height: 8,
      x: -4,
      y: (showChildren ? ZONE_HEADER + 4 : HEADER_H) + idx * ROW_H + ROW_H / 2 - 4,
      layoutOptions: { 'elk.port.side': 'WEST' },
    }));
    if (n.kind === 'zone' && showChildren) {
      const z = n.zone!;
      const minW = textWidth(`${z.name} · VLAN ${z.vlan ?? ''}`, 8.2) + textWidth(`${z.trust} trust · micro-segmented · ${z.cidrs.join(', ')}`, 6.4) + 60;
      return {
        id,
        layoutOptions: {
          ...column(id),
          'elk.padding': `[top=${ZONE_HEADER + 12},left=18,bottom=18,right=18]`,
          'elk.nodeSize.minimum': `(${Math.max(240, minW)}, 80)`,
          'elk.nodeSize.constraints': 'MINIMUM_SIZE',
        },
        children: n.children.map(toElk),
      };
    }
    if (showChildren) {
      const minW = textWidth(n.element!.name, 8) + textWidth([n.element!.kind, n.element!.tech].filter(Boolean).join(' · ')) + 80;
      return {
        id,
        ports,
        layoutOptions: {
          ...column(id),
          'elk.padding': `[top=${ZONE_HEADER + 10 + ifaces.length * ROW_H},left=16,bottom=${14 + badgeH},right=16]`,
          'elk.portConstraints': 'FIXED_POS',
          'elk.nodeSize.minimum': `(${Math.max(220, minW)}, 80)`,
          'elk.nodeSize.constraints': 'MINIMUM_SIZE',
        },
        children: n.children.map(toElk),
      };
    }
    // leaf (or collapsed container)
    const sub = [n.element?.tech ?? n.element?.kind, n.element?.owner].filter(Boolean).join(' · ');
    const titleW = Math.max(textWidth(n.element?.name ?? n.zone?.name ?? id, 7.5), textWidth(sub, 6.2)) + 70;
    return {
      id,
      width: n.zone?.display ? SYSTEM_BOX_W : Math.max(NODE_W, Math.min(360, titleW)),
      height: n.kind === 'zone' ? (n.zone?.display ? SYSTEM_BOX_H : 70) : HEADER_H + ifaces.length * ROW_H + (ifaces.length ? 8 : 6) + badgeH,
      ports,
      layoutOptions: { ...column(id), 'elk.portConstraints': 'FIXED_POS' },
    };
  };

  const elkEdges: ElkExtendedEdge[] = edges.map((e) => ({
    id: e.id,
    sources: e.reversed ? [e.target] : [e.source],
    targets: e.reversed ? [e.source] : [e.targetPort ?? e.target],
    labels: view.edgeLabels === false ? [] : [{ id: `${e.id}_l`, text: e.label, width: textWidth(e.label), height: 16 }],
  }));

  // layout hints "after" / "before": invisible edges that only steer the layering
  const isAncestor = (x: string, y: string) => ancestors(tree, y).includes(x);
  const seen = new Set<string>();
  for (const n of tree.values()) {
    const l = (n.element ?? n.zone)?.layout;
    if (!l) continue;
    const pairs = [...l.after.map((o) => [o, n.id]), ...l.before.map((o) => [n.id, o])];
    for (const [from, to] of pairs) {
      if (!tree.has(from) || !tree.has(to)) continue;
      const s = representative(tree, view.collapsed, from);
      const t = representative(tree, view.collapsed, to);
      if (s === t || isAncestor(s, t) || isAncestor(t, s) || seen.has(`${s}>${t}`)) continue;
      seen.add(`${s}>${t}`);
      elkEdges.push({ id: `hint:${s}>${t}`, sources: [s], targets: [t] });
    }
  }

  const k = view.spacing === 'compact' ? 0.65 : view.spacing === 'wide' ? 1.5 : 1;
  const sp = (v: number) => String(Math.round(v * k));
  const root: ElkNode = {
    id: ROOT,
    layoutOptions: {
      'elk.algorithm': 'layered',
      'elk.direction': view.direction,
      'elk.hierarchyHandling': 'INCLUDE_CHILDREN',
      'elk.layered.spacing.nodeNodeBetweenLayers': sp(70),
      'elk.spacing.nodeNode': sp(28),
      'elk.layered.spacing.edgeNodeBetweenLayers': sp(20),
      'elk.spacing.edgeEdge': sp(12),
      'elk.spacing.edgeLabel': '4',
      'elk.edgeLabels.placement': 'CENTER',
      'elk.edgeRouting': 'ORTHOGONAL',
      'elk.layered.nodePlacement.strategy': 'NETWORK_SIMPLEX',
      'elk.layered.considerModelOrder.strategy': 'NODES_AND_EDGES',
      'elk.padding': '[top=40,left=40,bottom=40,right=40]',
    },
    children: tree.get(ROOT)!.children.map(toElk),
    edges: elkEdges,
  };
  return elk.layout(root);
}

/** Absolute boxes of every laid-out node. */
export interface Box {
  x: number;
  y: number;
  w: number;
  h: number;
}

export function absoluteBoxes(root: ElkNode): Map<string, Box> {
  const out = new Map<string, Box>();
  const walk = (n: ElkNode, ox: number, oy: number) => {
    for (const c of n.children ?? []) {
      const x = ox + (c.x ?? 0);
      const y = oy + (c.y ?? 0);
      out.set(c.id, { x, y, w: c.width ?? 0, h: c.height ?? 0 });
      walk(c, x, y);
    }
  };
  walk(root, 0, 0);
  return out;
}
