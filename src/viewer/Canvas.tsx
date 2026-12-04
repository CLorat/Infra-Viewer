import type { ElkEdgeSection, ElkExtendedEdge, ElkNode } from 'elkjs/lib/elk-api';
import { forwardRef, useCallback, useEffect, useImperativeHandle, useMemo, useRef, useState } from 'react';
import { formatPorts } from '../model/net';
import type { Analysis, Severity } from '../model/types';
import { absoluteBoxes, BADGE_H, countDescendants, HEADER_H, ROOT, ROW_H, visibleInterfaces, ZONE_HEADER, type AspectBadge, type EdgeInfo, type TreeNode } from './graph';
import { IconTile, KIND_ICON, SvgIcon, TRUST_ICON } from './icons';
import type { LiveMark } from './ops';
import type { Display } from './display';
import { CONNECTION_COLORS, CONNECTION_DASH, EXPOSURE_STYLE, KIND_COLOR, SEVERITY_COLOR, TRUST_STYLE } from './theme';

export type Selection = { kind: 'node'; id: string } | { kind: 'edge'; id: string } | null;

export interface Emphasis {
  /** If set, everything not in these sets is dimmed. */
  nodes?: Set<string>;
  edges?: Set<string>;
  /** Extra highlight (e.g. internet-exposed). */
  hot?: Set<string>;
  /** hop distance labels (exposure mode). */
  hops?: Map<string, number>;
}

export interface CanvasHandle {
  fit(): void;
  focus(id: string): void;
  focusMany(ids: string[]): void;
  zoom(f: number): void;
  svg(): SVGSVGElement | null;
}

interface Props {
  analysis: Analysis;
  tree: Map<string, TreeNode>;
  layout: ElkNode | null;
  edges: EdgeInfo[];
  collapsed: Set<string>;
  selection: Selection;
  emphasis: Emphasis;
  severityByRef: Map<string, { error: number; warning: number; info: number }>;
  badges: Map<string, AspectBadge[]>;
  /** Optional colour per node (e.g. protection needs). */
  tint?: Map<string, string>;
  /** Live status per node (Prometheus health, alerts, GLPI tickets). */
  live?: Map<string, LiveMark>;
  display?: Pick<Display, 'interfaces' | 'aspectBadges' | 'findingBadges'>;
  /** Pixels on the left covered by the rail and open panels – fitting keeps clear of them. */
  insetLeft?: number;
  /** Width covered on the right (details sidebar). */
  insetRight?: number;
  /** Changing this re-fits the view (e.g. when switching between views). */
  fitKey?: string;
  onSelect(sel: Selection): void;
  onToggle(id: string): void;
}

const clamp = (v: number, a: number, b: number) => Math.max(a, Math.min(b, v));

export const Canvas = forwardRef<CanvasHandle, Props>(function Canvas(props, ref) {
  const { analysis, tree, layout, edges, collapsed, selection, emphasis, severityByRef, badges: aspectBadges, onSelect, onToggle } = props;
  const wrap = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const [t, setT] = useState({ x: 0, y: 0, k: 1 });
  const tRef = useRef(t);
  tRef.current = t;
  const drag = useRef<{ x: number; y: number; tx: number; ty: number; moved: boolean } | null>(null);
  const boxes = useMemo(() => (layout ? absoluteBoxes(layout) : new Map()), [layout]);
  const edgeById = useMemo(() => new Map(edges.map((e) => [e.id, e])), [edges]);
  const exposed = analysis.exposed;
  const systemsById = useMemo(() => new Map(analysis.landscape.systems.map((s) => [s.id, s])), [analysis]);

  const fit = useCallback(() => {
    if (!layout || !wrap.current) return;
    const full = wrap.current.clientWidth;
    const left = Math.min(props.insetLeft ?? 0, full * 0.4);
    const W = full - left - Math.min(props.insetRight ?? 0, full * 0.35);
    const H = wrap.current.clientHeight;
    const k = clamp(Math.min(W / (layout.width ?? 1), H / (layout.height ?? 1)) * 0.95, 0.05, 2);
    setT({ k, x: left + (W - (layout.width ?? 0) * k) / 2, y: (H - (layout.height ?? 0) * k) / 2 });
  }, [layout, props.insetLeft, props.insetRight]);

  const focus = useCallback(
    (id: string) => {
      const b = boxes.get(id);
      if (!b || !wrap.current) return;
      // keep clear of the details sidebar on the right
      const W = wrap.current.clientWidth - (wrap.current.clientWidth > 900 ? 400 : 0);
      const H = wrap.current.clientHeight;
      const k = clamp(Math.min(W / (b.w + 200), H / (b.h + 200), 1.4), 0.1, 2);
      setT({ k, x: W / 2 - (b.x + b.w / 2) * k, y: H / 2 - (b.y + b.h / 2) * k });
    },
    [boxes],
  );

  /** Zoom to the bounding box of several nodes, keeping clear of the left panels. */
  const focusMany = useCallback(
    (ids: string[]) => {
      const bs = ids.map((i) => boxes.get(i)).filter((b): b is NonNullable<typeof b> => !!b);
      if (!bs.length || !wrap.current) return;
      const x0 = Math.min(...bs.map((b) => b.x));
      const y0 = Math.min(...bs.map((b) => b.y));
      const x1 = Math.max(...bs.map((b) => b.x + b.w));
      const y1 = Math.max(...bs.map((b) => b.y + b.h));
      const left = Math.min(props.insetLeft ?? 0, wrap.current.clientWidth * 0.4);
      const W = wrap.current.clientWidth - left - Math.min(props.insetRight ?? 0, wrap.current.clientWidth * 0.35);
      const H = wrap.current.clientHeight;
      const k = clamp(Math.min(W / (x1 - x0 + 120), H / (y1 - y0 + 120), 1.4), 0.1, 2);
      setT({ k, x: left + W / 2 - ((x0 + x1) / 2) * k, y: H / 2 - ((y0 + y1) / 2) * k });
    },
    [boxes, props.insetLeft, props.insetRight],
  );

  const zoomBy = useCallback((f: number, cx?: number, cy?: number) => {
    const el = wrap.current;
    if (!el) return;
    const { x, y, k } = tRef.current;
    const mx = cx ?? el.clientWidth / 2;
    const my = cy ?? el.clientHeight / 2;
    const k2 = clamp(k * f, 0.05, 4);
    setT({ k: k2, x: mx - ((mx - x) * k2) / k, y: my - ((my - y) * k2) / k });
  }, []);

  useImperativeHandle(ref, () => ({ fit, focus, focusMany, zoom: (f) => zoomBy(f), svg: () => svgRef.current }), [fit, focus, focusMany, zoomBy]);

  // fit once on first layout
  const fitted = useRef<string | null>(null);
  useEffect(() => {
    const key = props.fitKey ?? '';
    if (layout && fitted.current !== key) {
      fitted.current = key;
      fit();
    }
  }, [layout, fit, props.fitKey]);

  useEffect(() => {
    const el = wrap.current;
    if (!el) return;
    const onWheel = (ev: WheelEvent) => {
      ev.preventDefault();
      const r = el.getBoundingClientRect();
      // mouse wheel / pinch → zoom at cursor; two-finger trackpad scroll or shift+wheel → pan
      const pan = !ev.ctrlKey && (Math.abs(ev.deltaX) > 0 || ev.shiftKey);
      if (pan) {
        setT((p) => ({ ...p, x: p.x - (ev.shiftKey && !ev.deltaX ? ev.deltaY : ev.deltaX), y: p.y - (ev.shiftKey ? 0 : ev.deltaY) }));
      } else {
        const unit = ev.deltaMode === 1 ? 16 : 1;
        zoomBy(Math.exp(-ev.deltaY * unit * (ev.ctrlKey ? 0.01 : 0.0015)), ev.clientX - r.left, ev.clientY - r.top);
      }
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, [zoomBy]);

  const onPointerDown = (ev: React.PointerEvent) => {
    if (ev.button !== 0 && ev.button !== 1) return;
    drag.current = { x: ev.clientX, y: ev.clientY, tx: t.x, ty: t.y, moved: false };
  };
  const onPointerMove = (ev: React.PointerEvent) => {
    const d = drag.current;
    if (!d) return;
    const dx = ev.clientX - d.x;
    const dy = ev.clientY - d.y;
    if (!d.moved && Math.abs(dx) + Math.abs(dy) > 3) {
      d.moved = true;
      // capture only once a drag really starts, so plain clicks still reach nodes
      (ev.currentTarget as Element).setPointerCapture(ev.pointerId);
    }
    if (d.moved) setT((p) => ({ ...p, x: d.tx + dx, y: d.ty + dy }));
  };
  const onPointerUp = () => {
    setTimeout(() => (drag.current = null), 0);
  };
  const click = (fn: () => void) => (ev: React.MouseEvent) => {
    ev.stopPropagation();
    if (drag.current?.moved) return;
    fn();
  };

  const dimNode = (id: string) => !!emphasis.nodes && !emphasis.nodes.has(id);
  const dimEdge = (id: string) => !!emphasis.edges && !emphasis.edges.has(id);
  const detail = t.k > 0.45;

  // ----------------------------------------------------------------- nodes
  const renderNode = (n: ElkNode): React.ReactNode => {
    const info = tree.get(n.id);
    if (!info) return null;
    const w = n.width ?? 0;
    const h = n.height ?? 0;
    const isSel = selection?.kind === 'node' && selection.id === n.id;
    const expanded = info.children.length > 0 && !collapsed.has(n.id);
    const sev = severityByRef.get(n.id);
    const dim = dimNode(n.id);
    const hot = emphasis.hot?.has(n.id);
    const hop = emphasis.hops?.get(n.id);
    const children = (n.children ?? []).map(renderNode);
    const common = {
      className: `node${dim ? ' dim' : ''}${isSel ? ' selected' : ''}${hot ? ' hot' : ''}`,
      style: { transform: `translate(${n.x ?? 0}px, ${n.y ?? 0}px)` },
      onClick: click(() => onSelect({ kind: 'node', id: n.id })),
      onDoubleClick: (ev: React.MouseEvent) => {
        ev.stopPropagation();
        if (info.children.length) onToggle(n.id);
      },
    };

    if (info.kind === 'zone') {
      const z = info.zone!;
      const st = z.display ? { stroke: z.display.color, fill: z.display.color + '0f', label: z.display.subtitle } : TRUST_STYLE[z.trust];
      const dash = z.display ? undefined : '8 5';
      if (expanded) {
        return (
          <g key={n.id} {...common} className={`${common.className} zone`}>
            <rect width={w} height={h} rx={14} fill={st.fill} stroke={st.stroke} strokeWidth={isSel ? 3 : z.display ? 2 : 1.5} strokeDasharray={dash} />
            {z.display && z.display.systems.length > 1 && <SystemStripes systems={z.display.systems} systemsById={systemsById} w={w} />}
            <g className="zone-header">
              <SvgIcon name={z.icon} fallback={TRUST_ICON[z.trust]} x={14} y={10} size={18} color={st.stroke} />
              <text x={38} y={24} className="zone-title" fill={st.stroke}>
                {z.name}
                {z.vlan ? ` · VLAN ${z.vlan}` : ''}
              </text>
              <text x={w - 14} y={24} textAnchor="end" className="zone-sub" fill={st.stroke}>
                {st.label}
                {z.microsegmented ? ' · micro-segmented' : ''}
                {z.cidrs.length && z.trust !== 'untrusted' ? ` · ${z.cidrs.join(', ')}` : ''}
              </text>
            </g>
            <ToggleButton x={w - 14} y={36} expanded onClick={click(() => onToggle(n.id))} />
            {children}
          </g>
        );
      }
      if (z.display) {
        // systems view: a closed system is one C4-style box – click opens it
        const lines = wrapText(z.description ?? '', 40, 2);
        const n0 = countDescendants(tree, n.id);
        return (
          <g key={n.id} {...common} className={`${common.className} system-box`}>
            <title>{`${z.name} – click to open`}</title>
            <rect width={w} height={h} rx={12} fill={st.stroke} fillOpacity={0.1} stroke={st.stroke} strokeWidth={isSel ? 3.5 : 2} />
            {z.display.systems.length > 1 && <SystemStripes systems={z.display.systems} systemsById={systemsById} w={w} />}
            <SvgIcon name={z.icon} fallback="layout-grid" x={14} y={14} size={22} color={st.stroke} />
            <text x={44} y={30} className="system-box-title" fill={st.stroke}>
              {z.name.length > 24 ? z.name.slice(0, 23) + '…' : z.name}
            </text>
            <text x={44} y={44} className="zone-sub" fill={st.stroke}>
              {st.label}
            </text>
            {lines.map((l, i) => (
              <text key={i} x={16} y={66 + i * 14} className="system-box-desc">
                {l}
              </text>
            ))}
            <text x={16} y={h - 12} className="zone-sub" fill={st.stroke}>
              {n0} {n0 === 1 ? 'part' : 'parts'}
            </text>
            <text x={w - 14} y={h - 12} textAnchor="end" className="system-box-open" fill={st.stroke}>
              open ›
            </text>
          </g>
        );
      }
      return (
        <g key={n.id} {...common}>
          <rect width={w} height={h} rx={14} fill={st.fill} stroke={st.stroke} strokeWidth={isSel ? 3 : 2} strokeDasharray={dash} />
          <SvgIcon name={z.icon} fallback={TRUST_ICON[z.trust]} x={14} y={14} size={18} color={st.stroke} />
          <text x={38} y={28} className="zone-title" fill={st.stroke}>
            {z.name}
            {z.vlan ? ` · VLAN ${z.vlan}` : ''}
          </text>
          <text x={16} y={50} className="zone-sub" fill={st.stroke}>
            {countDescendants(tree, n.id)} elements · {st.label}
          </text>
          <ToggleButton x={w - 14} y={14} expanded={false} onClick={click(() => onToggle(n.id))} />
        </g>
      );
    }

    const e = info.element!;
    const color = KIND_COLOR[e.kind] ?? '#475569';
    const tintC = props.tint?.get(e.id);
    const ifaceY0 = expanded ? ZONE_HEADER + 4 : HEADER_H;
    const ifaces = visibleInterfaces(e, props.display?.interfaces !== false).map((i, idx) => {
      const ex = EXPOSURE_STYLE[i.exposure];
      const y = ifaceY0 + idx * ROW_H;
      const isExposed = exposed[e.id]?.interfaces.includes(i.id);
      return (
        <g key={i.id} className="iface">
          <rect x={-4} y={y + ROW_H / 2 - 4} width={8} height={8} rx={2} fill={ex.color} stroke="#fff" strokeWidth={1} />
          <text x={12} y={y + 13} className="iface-text">
            <tspan className="iface-port">{formatPorts(i.ports)}</tspan>
            <tspan dx={6}>{i.app ?? i.protocol}</tspan>
            <tspan dx={6} fill={ex.color} className="iface-exp">
              {isExposed ? '🌐 ' : ''}
              {ex.label}
            </tspan>
          </text>
        </g>
      );
    });
    const aspectRow = (props.display?.aspectBadges === false ? [] : (aspectBadges.get(e.id) ?? [])).map((b, i) => (
      <g key={b.aspect.id} transform={`translate(${14 + i * 22}, ${h - BADGE_H / 2 - 3})`} className={`aspect-badge${b.gap ? ' gap' : ''}`}>
        <title>
          {b.gap ? `Gap: should be covered by “${b.aspect.name}” but is not` : b.aspect.name}
        </title>
        <circle r={9} fill={b.gap ? '#fff' : b.aspect.color} stroke={b.gap ? SEVERITY_COLOR.error : 'none'} strokeWidth={1.5} strokeDasharray={b.gap ? '3 2' : undefined} />
        <SvgIcon name={b.aspect.icon} fallback="layers" x={-6} y={-6} size={12} color={b.gap ? SEVERITY_COLOR.error : '#fff'} />
      </g>
    ));
    const lm = props.live?.get(e.id);
    const liveBadge = lm ? (
      <g transform="translate(14,-8)" className="live-badge">
        <title>{lm.title}</title>
        <rect x={-9} y={-9} width={18 + (lm.text ? lm.text.length * 6.4 + 6 : 0)} height={18} rx={9} fill="#fff" stroke={lm.color} strokeWidth={1.5} />
        <circle r={5} fill={lm.color} />
        {lm.text && (
          <text x={9} y={4} className="live-text">
            {lm.text}
          </text>
        )}
      </g>
    ) : null;
    const badges = props.display?.findingBadges === false ? null : (
      <g transform={`translate(${w - 8}, -8)`}>
        {sev && (sev.error || sev.warning) ? (
          <g>
            <circle r={10} fill={sev.error ? SEVERITY_COLOR.error : SEVERITY_COLOR.warning} />
            <text textAnchor="middle" y={4} className="badge-text">
              {sev.error || sev.warning}
            </text>
          </g>
        ) : null}
        {exposed[e.id] ? (
          <g transform="translate(-24,0)">
            <circle r={10} fill="#fff" stroke={SEVERITY_COLOR.error} strokeWidth={1.5} />
            <text textAnchor="middle" y={4} fontSize={12}>
              🌐
            </text>
          </g>
        ) : null}
        {hop !== undefined && hop > 0 ? (
          <g transform="translate(-48,0)">
            <rect x={-14} y={-9} width={28} height={18} rx={9} fill="#7f1d1d" />
            <text textAnchor="middle" y={4} className="badge-text">
              +{hop}
            </text>
          </g>
        ) : null}
      </g>
    );

    if (expanded) {
      return (
        <g key={n.id} {...common} className={`${common.className} container`}>
          <rect width={w} height={h} rx={10} fill="rgba(255,255,255,0.72)" stroke={tintC ?? color} strokeWidth={isSel ? 3 : tintC ? 2.5 : 1.2} />
          <IconTile name={e.icon} fallback={KIND_ICON[e.kind]} x={10} y={6} size={22} color={color} />
          <text x={40} y={22} className="container-title">
            {e.name}
          </text>
          <text x={w - 34} y={22} textAnchor="end" className="node-sub">
            {[e.kind, e.tech].filter(Boolean).join(' · ')}
          </text>
          <ToggleButton x={w - 14} y={16} expanded onClick={click(() => onToggle(n.id))} />
          {ifaces}
          {aspectRow}
          {badges}
          {liveBadge}
          {children}
        </g>
      );
    }
    const hidden = info.children.length ? countDescendants(tree, n.id) : 0;
    return (
      <g key={n.id} {...common} className={`${common.className} leaf`}>
        <rect width={w} height={h} rx={8} className="leaf-bg" stroke={isSel ? '#0f172a' : (tintC ?? color)} strokeWidth={isSel ? 2.5 : tintC ? 2.5 : 1.2} style={tintC ? { fill: tintC + '1c' } : undefined} />
        <rect width={tintC ? 8 : 5} height={h} rx={2} fill={tintC ?? color} />
        <IconTile name={e.icon} fallback={KIND_ICON[e.kind]} x={11} y={8} size={30} color={color} />
        <text x={50} y={21} className="node-title">
          {e.name}
        </text>
        <text x={50} y={37} className="node-sub">
          {[e.tech ?? e.kind, e.owner].filter(Boolean).join(' · ')}
        </text>
        {ifaces}
        {aspectRow}
        {hidden > 0 && (
          <g onClick={click(() => onToggle(n.id))} className="expander">
            <rect x={w - 46} y={h - 22} width={40} height={16} rx={8} fill="#e2e8f0" />
            <text x={w - 26} y={h - 10} textAnchor="middle" className="node-sub">
              +{hidden}
            </text>
          </g>
        )}
        {badges}
        {liveBadge}
      </g>
    );
  };

  // ----------------------------------------------------------------- edges
  const containerOffset = (cid: string | undefined) => {
    if (!cid || cid === ROOT) return { x: 0, y: 0 };
    const b = boxes.get(cid);
    return b ? { x: b.x, y: b.y } : { x: 0, y: 0 };
  };
  const colorsUsed = new Set<string>(['#475569', SEVERITY_COLOR.error, '#0f172a']);
  const edgeEls = (layout?.edges ?? []).map((le: ElkExtendedEdge & { container?: string }) => {
    const info = edgeById.get(le.id);
    if (!info) return null;
    const off = containerOffset(le.container);
    const d = (le.sections ?? [])
      .map((s: ElkEdgeSection) =>
        [s.startPoint, ...(s.bendPoints ?? []), s.endPoint].map((p, i) => `${i ? 'L' : 'M'}${p.x + off.x},${p.y + off.y}`).join(' '),
      )
      .join(' ');
    const worst = worstSeverity(info, severityByRef);
    const unencrypted = info.connections.some((c) => c.encrypted === false);
    const encrypted = info.connections.every((c) => c.encrypted === true);
    const base = info.types.length === 1 ? CONNECTION_COLORS[info.types[0]] : '#475569';
    const isSel = selection?.kind === 'edge' && selection.id === info.id;
    const color = worst === 'error' ? SEVERITY_COLOR.error : isSel ? '#0f172a' : base;
    colorsUsed.add(color);
    const dash = info.types.length === 1 ? CONNECTION_DASH[info.types[0]] : undefined;
    // no label from the layout (labels off): put one on the middle segment when needed
    const lbl =
      le.labels?.[0] ??
      (() => {
        const pts = (le.sections ?? []).flatMap((s: ElkEdgeSection) => [s.startPoint, ...(s.bendPoints ?? []), s.endPoint]);
        if (pts.length < 2) return undefined;
        let best = 0;
        let bi = 0;
        for (let i = 0; i < pts.length - 1; i++) {
          const len = Math.abs(pts[i + 1].x - pts[i].x) + Math.abs(pts[i + 1].y - pts[i].y);
          if (len > best) (best = len), (bi = i);
        }
        const width = Math.ceil(info.label.length * 6.4) + 8;
        return { text: info.label, width, height: 16, x: (pts[bi].x + pts[bi + 1].x) / 2 - width / 2, y: (pts[bi].y + pts[bi + 1].y) / 2 - 8 };
      })();
    const dim = dimEdge(info.id);
    const showLabel = (detail && !!le.labels?.length) || isSel || (emphasis.edges?.has(info.id) ?? false);
    const filteredByFw = info.connections.some((c) => analysis.connectionFiltered[c.id]);
    return (
      <g key={info.id} className={`edge${dim ? ' dim' : ''}${isSel ? ' selected' : ''}`} onClick={click(() => onSelect({ kind: 'edge', id: info.id }))}>
        <path d={d} className="edge-hit" />
        <path
          d={d}
          fill="none"
          stroke={color}
          strokeWidth={isSel ? 3 : worst === 'error' ? 2.5 : info.connections.length > 1 ? 2 : 1.5}
          strokeDasharray={dash}
          markerEnd={info.reversed ? undefined : `url(#arrow-${color.slice(1)})`}
          markerStart={info.reversed ? `url(#arrow-${color.slice(1)})` : undefined}
        />
        {lbl && showLabel && (
          <g transform={`translate(${(lbl.x ?? 0) + off.x}, ${(lbl.y ?? 0) + off.y})`} className="edge-label">
            <rect
              x={-2}
              y={-1}
              width={(lbl.width ?? 0) + 4 + (filteredByFw ? 14 : 0) + (unencrypted || !encrypted ? 14 : 0)}
              height={(lbl.height ?? 0) + 2}
              rx={4}
              fill={worst === 'error' ? '#fee2e2' : worst === 'warning' ? '#fef3c7' : '#ffffff'}
              stroke={worst === 'error' ? SEVERITY_COLOR.error : worst === 'warning' ? SEVERITY_COLOR.warning : '#cbd5e1'}
            />
            <text x={4} y={12} className="edge-text">
              {unencrypted ? '🔓 ' : !encrypted ? '❔ ' : ''}
              {filteredByFw ? '🧱 ' : ''}
              {lbl.text}
            </text>
          </g>
        )}
      </g>
    );
  });

  return (
    <div
      ref={wrap}
      className="canvas"
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={onPointerUp}
      onClick={() => !drag.current?.moved && onSelect(null)}
    >
      <svg ref={svgRef} width="100%" height="100%" xmlns="http://www.w3.org/2000/svg">
        <defs>
          {[...new Set([...colorsUsed, ...Object.values(CONNECTION_COLORS)])].map((c) => (
            <marker key={c} id={`arrow-${c.slice(1)}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill={c} />
            </marker>
          ))}
          <pattern id="grid" width="24" height="24" patternUnits="userSpaceOnUse">
            <circle cx="1" cy="1" r="1" fill="#d7dde6" />
          </pattern>
          <filter id="shadow" x="-10%" y="-10%" width="130%" height="140%">
            <feDropShadow dx="0" dy="1.5" stdDeviation="2" floodColor="#0f172a" floodOpacity="0.12" />
          </filter>
        </defs>
        <rect width="100%" height="100%" fill="url(#grid)" className="bg" />
        <g transform={`translate(${t.x},${t.y}) scale(${t.k})`} className={detail ? '' : 'lod-low'}>
          {(layout?.children ?? []).map(renderNode)}
          <g className="edges">{edgeEls}</g>
        </g>
      </svg>
      <div className="zoom-indicator">{Math.round(t.k * 100)}%</div>
    </div>
  );
});

/** Coloured top stripe for boxes shared by several systems. */
function SystemStripes({ systems, systemsById, w }: { systems: string[]; systemsById: Map<string, { color: string }>; w: number }) {
  const seg = (w - 28) / systems.length;
  return (
    <g>
      {systems.map((s, i) => (
        <rect key={s} x={14 + i * seg} y={-3} width={seg} height={6} rx={3} fill={systemsById.get(s)?.color ?? '#94a3b8'} />
      ))}
    </g>
  );
}

function ToggleButton({ x, y, expanded, onClick }: { x: number; y: number; expanded: boolean; onClick: (e: React.MouseEvent) => void }) {
  return (
    <g className="toggle" transform={`translate(${x - 10}, ${y - 10})`} onClick={onClick}>
      <title>{expanded ? 'Collapse (double-click works too)' : 'Expand'}</title>
      <rect width={20} height={20} rx={5} fill="#fff" stroke="#94a3b8" />
      <text x={10} y={15} textAnchor="middle" className="toggle-text">
        {expanded ? '−' : '+'}
      </text>
    </g>
  );
}

function worstSeverity(e: EdgeInfo, sev: Map<string, { error: number; warning: number; info: number }>): Severity | undefined {
  let worst: Severity | undefined;
  for (const c of e.connections) {
    const s = sev.get(c.id);
    if (!s) continue;
    if (s.error) return 'error';
    if (s.warning) worst = 'warning';
  }
  return worst;
}

/** Word-wrap for SVG text: at most `max` lines of about `width` characters. */
function wrapText(text: string, width: number, max: number): string[] {
  const lines: string[] = [];
  let cur = '';
  for (const word of text.split(/\s+/).filter(Boolean)) {
    if (cur && (cur + ' ' + word).length > width) {
      lines.push(cur);
      cur = word;
      if (lines.length === max) break;
    } else cur = cur ? cur + ' ' + word : word;
  }
  if (lines.length < max && cur) lines.push(cur);
  else if (lines.length === max && cur) lines[max - 1] = lines[max - 1].replace(/.?$/, '…');
  return lines;
}
