import type { ElkNode } from 'elkjs/lib/elk-api';
import initial from 'virtual:landscape';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Index } from '../model/check';
import type { Analysis, ConnectionType, Finding, Severity } from '../model/types';
import { Canvas, type CanvasHandle, type Emphasis, type Selection } from './Canvas';
import { ancestors, aspectBadges, buildEdges, buildTree, layout, representative, ROOT } from './graph';
import { HtmlIcon, KIND_ICON } from './icons';
import { FindingList, Sidebar } from './Sidebar';
import { CONNECTION_COLORS, CONNECTION_DASH, CONNECTION_LABEL, EXPOSURE_STYLE, KIND_COLOR, SEVERITY_COLOR, SEVERITY_ICON, TRUST_STYLE } from './theme';

type Mode = 'all' | 'exposure';
const ALL_TYPES = Object.keys(CONNECTION_LABEL) as ConnectionType[];

export function App() {
  const [analysis, setAnalysis] = useState<Analysis>(initial);
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const [types, setTypes] = useState<Set<ConnectionType>>(new Set(ALL_TYPES));
  const [direction, setDirection] = useState<'RIGHT' | 'DOWN'>('RIGHT');
  const [selection, setSelection] = useState<Selection>(null);
  const [mode, setMode] = useState<Mode>('all');
  const [query, setQuery] = useState('');
  const [elk, setElk] = useState<ElkNode | null>(null);
  const [showFindings, setShowFindings] = useState(true);
  const [sevFilter, setSevFilter] = useState<Set<Severity>>(new Set(['error', 'warning']));
  const [showLegend, setShowLegend] = useState(false);
  const [pendingFocus, setPendingFocus] = useState<string | null>(null);
  const [aspectsOn, setAspectsOn] = useState<Set<string>>(new Set());
  const [aspectFocus, setAspectFocus] = useState<string | null>(null);
  const [showAspects, setShowAspects] = useState(true);
  const canvas = useRef<CanvasHandle>(null);

  // live reload when YAML files change (vite dev server)
  useEffect(() => {
    if (!import.meta.hot) return;
    const h = (data: Analysis) => setAnalysis(data);
    import.meta.hot.on('landscape:update', h);
    return () => import.meta.hot?.off?.('landscape:update', h);
  }, []);

  const ix = useMemo(() => new Index(analysis.landscape), [analysis]);
  const tree = useMemo(() => buildTree(analysis), [analysis]);
  const view = useMemo(() => ({ collapsed, types, direction, aspects: aspectsOn }), [collapsed, types, direction, aspectsOn]);
  const badges = useMemo(() => aspectBadges(analysis), [analysis]);
  const aspects = analysis.landscape.aspects ?? [];
  const focusAspect = (id: string | null) => {
    setAspectFocus(id);
    setSelection(null);
    if (id) setAspectsOn((prev) => new Set([...prev, id]));
  };
  const edges = useMemo(() => buildEdges(analysis, tree, view), [analysis, tree, view]);
  const edgeMap = useMemo(() => new Map(edges.map((e) => [e.id, e])), [edges]);

  useEffect(() => {
    let cancelled = false;
    layout(analysis, tree, view, edges)
      .then((r) => !cancelled && setElk(r))
      .catch((e) => console.error('layout failed', e));
    return () => {
      cancelled = true;
    };
  }, [analysis, tree, view, edges]);

  useEffect(() => {
    if (elk && pendingFocus) {
      canvas.current?.focus(pendingFocus);
      setPendingFocus(null);
    }
  }, [elk, pendingFocus]);

  // findings indexed by referenced id
  const { findingsByRef, severityByRef, counts } = useMemo(() => {
    const byRef = new Map<string, Finding[]>();
    const sev = new Map<string, { error: number; warning: number; info: number }>();
    const counts = { error: 0, warning: 0, info: 0 };
    for (const f of analysis.findings) {
      counts[f.severity]++;
      for (const r of new Set(f.refs)) {
        if (!byRef.has(r)) byRef.set(r, []);
        byRef.get(r)!.push(f);
        if (!sev.has(r)) sev.set(r, { error: 0, warning: 0, info: 0 });
        sev.get(r)![f.severity]++;
      }
    }
    return { findingsByRef: byRef, severityByRef: sev, counts };
  }, [analysis]);

  // ----------------------------------------------------------- emphasis
  const emphasis: Emphasis = useMemo(() => {
    const rep = (id: string) => representative(tree, collapsed, id);
    const withAncestors = (ids: Iterable<string>) => {
      const s = new Set<string>();
      for (const id of ids) {
        s.add(id);
        ancestors(tree, id).forEach((a) => s.add(a));
      }
      return s;
    };
    const q = query.trim().toLowerCase();
    if (q) {
      const hits = analysis.landscape.elements
        .filter((e) => [e.id, e.name, e.tech, e.owner, ...e.tags, ...e.ips].some((v) => v?.toLowerCase().includes(q)))
        .map((e) => rep(e.id));
      const zones = analysis.landscape.zones.filter((z) => [z.id, z.name, ...z.cidrs, z.vlan ? `vlan ${z.vlan}` : ''].some((v) => v.toLowerCase().includes(q))).map((z) => z.id);
      return { nodes: withAncestors([...hits, ...zones]), edges: new Set(), hot: new Set(hits) };
    }
    const fa = aspects.find((x) => x.id === aspectFocus);
    if (fa && !selection) {
      const ids = [...fa.members, ...fa.gaps, ...(fa.target ? [fa.target] : [])].filter((x) => tree.has(x)).map(rep);
      const es = edges.filter((e) => e.connections.some((c) => c.aspect === fa.id));
      return { nodes: withAncestors(ids), edges: new Set(es.map((e) => e.id)), hot: new Set(fa.gaps.map(rep)) };
    }
    if (selection?.kind === 'node' && tree.has(selection.id)) {
      const id = selection.id;
      const es = edges.filter((e) => e.source === id || e.target === id || ancestors(tree, e.source).includes(id) || ancestors(tree, e.target).includes(id));
      const ids = [id, ...es.flatMap((e) => [e.source, e.target])];
      // descendants of a selected container stay visible
      const desc = (n: string): string[] => (tree.get(n)?.children ?? []).flatMap((c) => [c, ...desc(c)]);
      return { nodes: withAncestors([...ids, ...desc(id)]), edges: new Set(es.map((e) => e.id)) };
    }
    if (selection?.kind === 'edge') {
      const e = edgeMap.get(selection.id);
      if (e) return { nodes: withAncestors([e.source, e.target]), edges: new Set([e.id]) };
    }
    if (mode === 'exposure') {
      // Attack surface: elements reachable from the internet and everything they talk to downstream.
      const hops = new Map<string, number>();
      const untrusted = analysis.landscape.elements.filter((e) => e.zone && ix.trustOf(e) === 'untrusted').map((e) => e.id);
      const queue: string[] = [];
      for (const id of Object.keys(analysis.exposed)) {
        hops.set(id, 0);
        queue.push(id);
      }
      while (queue.length) {
        const cur = queue.shift()!;
        for (const c of analysis.landscape.connections) {
          if (c.from !== cur || hops.has(c.to) || untrusted.includes(c.to)) continue;
          if (c.aspect ? !aspectsOn.has(c.aspect) : !types.has(c.type)) continue;
          hops.set(c.to, hops.get(cur)! + 1);
          queue.push(c.to);
        }
      }
      const reached = new Set([...hops.keys(), ...untrusted]);
      const hopsRep = new Map<string, number>();
      for (const [id, h] of hops) {
        const r = rep(id);
        hopsRep.set(r, Math.min(h, hopsRep.get(r) ?? 99));
      }
      const es = edges.filter((e) => e.connections.some((c) => reached.has(c.from) && reached.has(c.to)));
      return {
        nodes: withAncestors([...reached].map(rep)),
        edges: new Set(es.map((e) => e.id)),
        hot: new Set(Object.keys(analysis.exposed).map(rep)),
        hops: hopsRep,
      };
    }
    return {};
  }, [query, selection, mode, analysis, tree, collapsed, edges, edgeMap, ix, types, aspects, aspectFocus, aspectsOn]);

  // ----------------------------------------------------------- actions
  const toggle = useCallback((id: string) => {
    setCollapsed((prev) => {
      const s = new Set(prev);
      if (s.has(id)) s.delete(id);
      else s.add(id);
      return s;
    });
  }, []);

  /** zones: show zone-to-zone traffic only · systems: hide what runs inside hosts/clusters · all: everything */
  const setLevel = (level: 'zones' | 'systems' | 'all') => {
    const s = new Set<string>();
    for (const n of tree.values()) {
      if (n.id === ROOT || !n.children.length) continue;
      const hasSubZones = n.children.some((c) => tree.get(c)?.kind === 'zone');
      if (level === 'zones' && n.kind === 'zone' && !hasSubZones) s.add(n.id);
      if (level === 'systems' && n.kind === 'element') s.add(n.id);
    }
    setCollapsed(s);
  };

  const focusOn = useCallback(
    (id: string) => {
      if (!tree.has(id)) return;
      const anc = ancestors(tree, id);
      if (anc.some((a) => collapsed.has(a))) {
        setCollapsed((prev) => {
          const s = new Set(prev);
          anc.forEach((a) => s.delete(a));
          return s;
        });
      }
      setSelection({ kind: 'node', id });
      setPendingFocus(id);
    },
    [tree, collapsed],
  );

  const onFinding = (f: Finding) => {
    const asp = f.refs.find((r) => r.startsWith('aspect:'));
    if (asp) {
      focusAspect(asp.slice(7));
      const el = f.refs.find((r) => tree.has(r));
      if (el) setPendingFocus(el);
      return;
    }
    const conn = f.refs.map((r) => analysis.landscape.connections.find((c) => c.id === r)).find(Boolean);
    if (conn) {
      const e = edges.find((x) => x.connections.includes(conn));
      if (e) {
        setSelection({ kind: 'edge', id: e.id });
        setPendingFocus(e.target);
        return;
      }
    }
    const node = f.refs.find((r) => tree.has(r));
    if (node) focusOn(node);
  };

  const exportSvg = () => {
    const svg = canvas.current?.svg();
    if (!svg) return;
    const clone = svg.cloneNode(true) as SVGSVGElement;
    const g = clone.querySelector('g[transform]');
    g?.setAttribute('transform', 'translate(0,0) scale(1)');
    clone.querySelector('rect.bg')?.remove();
    clone.setAttribute('width', String(elk?.width ?? 1000));
    clone.setAttribute('height', String(elk?.height ?? 1000));
    clone.setAttribute('viewBox', `0 0 ${elk?.width ?? 1000} ${elk?.height ?? 1000}`);
    const style = document.createElement('style');
    style.textContent = [...document.styleSheets]
      .flatMap((s) => {
        try {
          return [...s.cssRules].map((r) => r.cssText);
        } catch {
          return [];
        }
      })
      .filter((t) => /^(\.node|\.edge|\.zone|\.iface|\.badge|\.toggle|text)/.test(t))
      .join('\n');
    clone.prepend(style);
    const blob = new Blob([new XMLSerializer().serializeToString(clone)], { type: 'image/svg+xml' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'landscape.svg';
    a.click();
  };

  const visibleFindings = analysis.findings.filter((f) => sevFilter.has(f.severity));
  const l = analysis.landscape;

  return (
    <div className="app">
      <header className="toolbar">
        <div className="title">
          <b>{l.title}</b>
          <span className="muted small">
            {l.elements.length} elements · {l.connections.length} connections · {l.firewall.length} rules
          </span>
        </div>
        <input className="search" placeholder="Search name, tag, tech, IP…  (/)" value={query} onChange={(e) => setQuery(e.target.value)} id="search" />
        <div className="group">
          <button className={mode === 'all' ? 'active' : ''} onClick={() => setMode('all')}>
            Landscape
          </button>
          <button className={mode === 'exposure' ? 'active danger' : ''} onClick={() => setMode('exposure')} title="Highlight what is reachable from the internet and what those elements talk to">
            🌐 Attack surface
          </button>
        </div>
        <div className="group" title="Level of detail">
          <button onClick={() => setLevel('zones')} title="Only zones – shows zone-to-zone traffic">
            Zones
          </button>
          <button onClick={() => setLevel('systems')} title="Collapse hosts, clusters and systems">
            Systems
          </button>
          <button onClick={() => setLevel('all')} title="Expand everything">
            All
          </button>
        </div>
        <div className="group">
          <button onClick={() => setDirection((d) => (d === 'RIGHT' ? 'DOWN' : 'RIGHT'))} title="Layout direction">
            {direction === 'RIGHT' ? '⇢' : '⇣'}
          </button>
          <button onClick={() => canvas.current?.zoom(1 / 1.25)} title="Zoom out">
            −
          </button>
          <button onClick={() => canvas.current?.zoom(1.25)} title="Zoom in">
            +
          </button>
          <button onClick={() => canvas.current?.fit()} title="Fit to screen (F)">
            ⤢
          </button>
          <button onClick={() => setShowLegend((s) => !s)} className={showLegend ? 'active' : ''}>
            Legend
          </button>
          {aspects.length > 0 && (
            <button onClick={() => setShowAspects((s) => !s)} className={showAspects ? 'active' : ''} title="SOC, AD, monitoring, backup … – concerns that touch many systems">
              Cross-cutting
            </button>
          )}
          <button onClick={exportSvg} title="Download as SVG">
            ⤓ SVG
          </button>
        </div>
        <button className={`counts ${counts.error ? 'has-errors' : ''}`} onClick={() => setShowFindings((s) => !s)}>
          <span style={{ color: SEVERITY_COLOR.error }}>
            {SEVERITY_ICON.error} {counts.error}
          </span>
          <span style={{ color: SEVERITY_COLOR.warning }}>
            {SEVERITY_ICON.warning} {counts.warning}
          </span>
          <span style={{ color: SEVERITY_COLOR.info }}>
            {SEVERITY_ICON.info} {counts.info}
          </span>
        </button>
      </header>

      <main>
        <Canvas
          ref={canvas}
          analysis={analysis}
          tree={tree}
          layout={elk}
          edges={edges}
          collapsed={collapsed}
          selection={selection}
          emphasis={emphasis}
          severityByRef={severityByRef}
          badges={badges}
          onSelect={setSelection}
          onToggle={toggle}
        />

        <div className="left-panels">
        {showAspects && aspects.length > 0 && (
          <div className="panel aspects">
            <div className="panel-head">
              <h4>Cross-cutting</h4>
              {aspectFocus && (
                <button className="link small" onClick={() => focusAspect(null)}>
                  clear focus
                </button>
              )}
              <button className="close" onClick={() => setShowAspects(false)}>
                ✕
              </button>
            </div>
            {aspects.map((a) => (
              <div key={a.id} className={`aspect-row${aspectFocus === a.id ? ' focused' : ''}`}>
                <button className="aspect-name" onClick={() => focusAspect(aspectFocus === a.id ? null : a.id)} title={a.description ?? 'Highlight coverage'}>
                  <HtmlIcon name={a.icon} fallback="layers" size={13} color={a.color} tile />
                  <span>
                    {a.name}
                    <span className="muted small">
                      {' '}
                      · {a.members.length} covered
                      {a.target ? ` → ${ix.el.get(a.target)?.name ?? a.target}` : ''}
                    </span>
                    {a.gaps.length > 0 && <span className="gap-count"> {a.gaps.length} gap{a.gaps.length > 1 ? 's' : ''}</span>}
                  </span>
                </button>
                {a.target && (
                  <label className="small" title="Draw the generated connections">
                    <input
                      type="checkbox"
                      checked={aspectsOn.has(a.id)}
                      onChange={() =>
                        setAspectsOn((prev) => {
                          const s = new Set(prev);
                          if (s.has(a.id)) s.delete(a.id);
                          else s.add(a.id);
                          return s;
                        })
                      }
                    />
                    flows
                  </label>
                )}
              </div>
            ))}
          </div>
        )}
        {showLegend && (
          <div className="panel legend">
            <h4>Element kinds</h4>
            <div className="kind-grid">
              {[...new Set(l.elements.map((e) => e.kind))].sort().map((k) => (
                <div key={k} className="legend-row">
                  <HtmlIcon name={KIND_ICON[k]} size={12} color={KIND_COLOR[k] ?? '#475569'} tile /> {k}
                </div>
              ))}
            </div>
            <h4>Connection types</h4>
            {ALL_TYPES.map((t) => (
              <label key={t} className="legend-row">
                <input
                  type="checkbox"
                  checked={types.has(t)}
                  onChange={() =>
                    setTypes((prev) => {
                      const s = new Set(prev);
                      if (s.has(t)) s.delete(t);
                      else s.add(t);
                      return s;
                    })
                  }
                />
                <svg width="34" height="10">
                  <line x1="0" y1="5" x2="34" y2="5" stroke={CONNECTION_COLORS[t]} strokeWidth="2" strokeDasharray={CONNECTION_DASH[t]} />
                </svg>
                {CONNECTION_LABEL[t]}
              </label>
            ))}
            <h4>Interface exposure</h4>
            {Object.entries(EXPOSURE_STYLE).map(([k, v]) => (
              <div key={k} className="legend-row">
                <span className="swatch" style={{ background: v.color }} /> {v.icon} {v.label}
              </div>
            ))}
            <h4>Zone trust</h4>
            {Object.entries(TRUST_STYLE).map(([k, v]) => (
              <div key={k} className="legend-row">
                <span className="swatch zone" style={{ background: v.fill, borderColor: v.stroke }} /> {v.label}
              </div>
            ))}
            <h4>Edge labels</h4>
            <div className="legend-row small">🧱 crosses a firewall · 🔓 plaintext · ❔ encryption not declared</div>
            <div className="legend-row small">🌐 reachable from the internet · +n hops from the internet</div>
            <p className="muted small">Double-click a container to collapse / expand. Drag to pan, wheel to zoom.</p>
          </div>
        )}
        </div>

        {showFindings && (
          <div className="panel findings-panel">
            <div className="panel-head">
              <h4>Checks</h4>
              {(['error', 'warning', 'info'] as Severity[]).map((s) => (
                <label key={s} className="small">
                  <input
                    type="checkbox"
                    checked={sevFilter.has(s)}
                    onChange={() =>
                      setSevFilter((prev) => {
                        const n = new Set(prev);
                        if (n.has(s)) n.delete(s);
                        else n.add(s);
                        return n;
                      })
                    }
                  />
                  <span style={{ color: SEVERITY_COLOR[s] }}>
                    {s} ({counts[s]})
                  </span>
                </label>
              ))}
              <button className="close" onClick={() => setShowFindings(false)}>
                ✕
              </button>
            </div>
            {visibleFindings.length === 0 ? <p className="muted small">Nothing to show 🎉</p> : <FindingList findings={visibleFindings} onClick={onFinding} />}
          </div>
        )}

        <Sidebar
          analysis={analysis}
          ix={ix}
          selection={selection}
          edges={edgeMap}
          findingsByRef={findingsByRef}
          onFocus={focusOn}
          onFocusAspect={(id) => focusAspect(id)}
          onClose={() => setSelection(null)}
        />
      </main>
      <KeyboardShortcuts onFit={() => canvas.current?.fit()} onEscape={() => (setSelection(null), setQuery(''), setAspectFocus(null))} />
    </div>
  );
}

function KeyboardShortcuts({ onFit, onEscape }: { onFit(): void; onEscape(): void }) {
  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      const typing = (e.target as HTMLElement)?.tagName === 'INPUT';
      if (e.key === 'Escape') {
        onEscape();
        (e.target as HTMLElement)?.blur?.();
      } else if (!typing && e.key === 'f') onFit();
      else if (!typing && e.key === '/') {
        e.preventDefault();
        document.getElementById('search')?.focus();
      }
    };
    window.addEventListener('keydown', h);
    return () => window.removeEventListener('keydown', h);
  }, [onFit, onEscape]);
  return null;
}
