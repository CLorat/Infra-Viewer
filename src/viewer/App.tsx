import type { ElkNode } from 'elkjs/lib/elk-api';
import initial from 'virtual:landscape';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { analyzeFiles, Index } from '../model/check';
import { formatPorts } from '../model/net';
import { flowsCsv, serverView, systemView } from '../model/views';
import type { SourceFile } from '../model/resolve';
import type { Analysis, CiaDim, ConnectionType, Finding, Risk, Severity, Status } from '../model/types';
import { age, liveMarks, OpsPanel } from './ops';
import { DISPLAY_LABEL, loadDisplay, PRESETS, presetOf, saveDisplay, type DetailLevel, type Display } from './display';
import { CIA_COLOR, CiaChips, RisksPanel } from './governance';
import { Canvas, type CanvasHandle, type Emphasis, type Selection } from './Canvas';
import { ancestors, aspectBadges, buildEdges, buildTree, layout, representative, ROOT, visibleElements, type SystemFilter } from './graph';
import { HtmlIcon, KIND_ICON } from './icons';
import { FindingList, Sidebar } from './Sidebar';
import { CONNECTION_COLORS, CONNECTION_DASH, CONNECTION_LABEL, EXPOSURE_STYLE, KIND_COLOR, SEVERITY_COLOR, SEVERITY_ICON, TRUST_STYLE } from './theme';

type Mode = 'all' | 'exposure';
type ViewMode = 'network' | 'systems' | 'servers';
type FlowFilter = 'all' | 'missing' | 'allowed';
const ALL_TYPES = Object.keys(CONNECTION_LABEL) as ConnectionType[];

export function App() {
  const [base, setBase] = useState<Analysis>(initial);
  const [viewMode, setViewMode] = useState<ViewMode>('network');
  /** The analysis as seen by the current view (network = as modelled, systems / servers = derived). */
  const [systemFocus, setSystemFocus] = useState<string | null>(null);
  /** Systems view: the system that is open (its box holds all its parts, shared ones too). */
  const openSystem = viewMode === 'systems' && systemFocus && base.landscape.systems.some((s) => s.id === systemFocus) ? systemFocus : null;
  const analysis = useMemo(
    () => (viewMode === 'systems' ? systemView(base, openSystem) : viewMode === 'servers' ? serverView(base) : base),
    [base, viewMode, openSystem],
  );
  const [bottom, setBottom] = useState<'checks' | 'flows' | 'risks' | 'ops' | null>(null);
  const [display, setDisplay] = useState<Display>(() => loadDisplay(initial.landscape.diagram?.detail));
  const updateDisplay = (d: Display | null) => {
    saveDisplay(d);
    const next = d ?? loadDisplay(base.landscape.diagram?.detail);
    // ports and labels change the box sizes → the layout is rebuilt; fit it once it is there
    if (next.interfaces !== display.interfaces || next.edgeLabels !== display.edgeLabels) setRefit(true);
    setDisplay(next);
  };
  const preset = presetOf(display);
  const [showDisplay, setShowDisplay] = useState(false);
  const [showAccepted, setShowAccepted] = useState(false);
  const [ciaColor, setCiaColor] = useState<CiaDim | null>(null);
  const [flowFilter, setFlowFilter] = useState<FlowFilter>('all');
  const [showSystems, setShowSystems] = useState(true);
  /** Containers marked `layout: { collapsed: true }` start collapsed. */
  const defaultCollapsed = (a: Analysis) =>
    new Set([...a.landscape.elements, ...a.landscape.zones].filter((x) => x.layout?.collapsed).map((x) => x.id));
  const [collapsed, setCollapsed] = useState<Set<string>>(() => defaultCollapsed(initial));
  const [types, setTypes] = useState<Set<ConnectionType>>(new Set(ALL_TYPES));
  const [direction, setDirection] = useState<'RIGHT' | 'DOWN'>(initial.landscape.diagram?.direction === 'down' ? 'DOWN' : 'RIGHT');
  const [filter, setFilter] = useState<SystemFilter>(() => ({
    hidden: new Set<string>(initial.landscape.systems.filter((s: { hidden?: boolean }) => s.hidden).map((s: { id: string }) => s.id)),
    only: new Set(),
    neighbours: true,
    showHidden: false,
  }));
  const [selection, setSelection] = useState<Selection>(null);
  const [mode, setMode] = useState<Mode>('all');
  const [query, setQuery] = useState('');
  const [elk, setElk] = useState<ElkNode | null>(null);
  const [sevFilter, setSevFilter] = useState<Set<Severity>>(new Set(['error', 'warning']));
  const [showLegend, setShowLegend] = useState(false);
  const [pendingFocus, setPendingFocus] = useState<string | null>(null);
  const [aspectsOn, setAspectsOn] = useState<Set<string>>(new Set());
  const [aspectFocus, setAspectFocus] = useState<string | null>(null);
  const [showAspects, setShowAspects] = useState(false);
  const [showAccess, setShowAccess] = useState(false);
  const canvas = useRef<CanvasHandle>(null);

  // live reload when YAML files change (vite dev server)
  const sources = useRef<SourceFile[]>(initial.sources);
  useEffect(() => {
    if (!import.meta.hot) return;
    const h = (data: Analysis & { sources: SourceFile[] }) => {
      sources.current = data.sources;
      setBase(data);
    };
    import.meta.hot.on('landscape:update', h);
    return () => import.meta.hot?.off?.('landscape:update', h);
  }, []);

  // live status: status.json next to the viewer, written by `npm run sync -- --publish …`
  // (the dev server serves it from status/). Re-analysed in the browser when it changes.
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      try {
        const r = await fetch('./status.json', { cache: 'no-store' });
        if (r.ok && (r.headers.get('content-type') ?? '').includes('json')) {
          const status = (await r.json()) as Status;
          setBase((prev) => {
            if (prev.ops?.glpi?.fetchedAt === status.glpi?.fetchedAt && prev.ops?.monitoring?.fetchedAt === status.monitoring?.fetchedAt) return prev;
            const next = analyzeFiles(sources.current, { status });
            // keep load-time findings (YAML syntax, missing icon files)
            next.findings.unshift(...prev.findings.filter((f) => f.code === 'yaml-syntax' || f.code === 'missing-icon'));
            return next;
          });
        }
      } catch {
        /* no status published – fine */
      }
      timer = setTimeout(poll, 60_000);
    };
    poll();
    return () => clearTimeout(timer);
  }, []);

  const ix = useMemo(() => new Index(analysis.landscape), [analysis]);
  // isolated focus: a selected system / process / role / risk / aspect shows only its parts
  const focusKey = display.isolate ? (systemFocus ?? (aspectFocus ? `aspect:${aspectFocus}` : null)) : null;
  const focusSet = useMemo(() => {
    if (!focusKey) return null;
    if (focusKey.startsWith('aspect:')) {
      const asp = analysis.landscape.aspects.find((x) => x.id === focusKey.slice(7));
      return asp ? new Set([...asp.members, ...asp.gaps, ...(asp.target ? [asp.target] : [])]) : null;
    }
    const m = focusTargets(focusKey).members;
    return m.length ? new Set(m) : null;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusKey, analysis]);
  const visible = useMemo(() => visibleElements(analysis, { ...filter, focus: focusSet }), [analysis, filter, focusSet]);
  const tree = useMemo(() => buildTree(analysis, visible), [analysis, visible]);
  const spacing = base.landscape.diagram?.spacing;
  const view = useMemo(
    () => ({ collapsed, types, direction, aspects: aspectsOn, spacing, interfaces: display.interfaces, edgeLabels: display.edgeLabels, aspectBadges: display.aspectBadges }),
    [collapsed, types, direction, aspectsOn, spacing, display.interfaces, display.edgeLabels, display.aspectBadges],
  );
  const toggleSystem = (kind: 'hidden' | 'only', id: string) =>
    setFilter((f) => {
      const set = new Set(f[kind]);
      if (set.has(id)) set.delete(id);
      else set.add(id);
      const other = new Set(f[kind === 'hidden' ? 'only' : 'hidden']);
      other.delete(id);
      return kind === 'hidden' ? { ...f, hidden: set, only: other } : { ...f, only: set, hidden: other };
    });
  const resetFilter = () => setFilter((f) => ({ ...f, hidden: new Set(), only: new Set(), showHidden: false }));
  const markedHidden = base.landscape.elements.filter((e) => e.layout?.hidden).length;
  const filterActive = filter.only.size > 0 || filter.hidden.size > 0 || filter.showHidden;
  const sysName = (id: string) => base.landscape.systems.find((x) => x.id === id)?.name ?? id;
  const focusLabel = (key: string) => {
    const [kind, ...rest] = key.split(':');
    const id = rest.join(':');
    const L = base.landscape;
    if (!rest.length) return sysName(key);
    if (kind === 'process') return L.processes.find((x) => x.id === id)?.name ?? id;
    if (kind === 'role') return `role ${L.roles.find((x) => x.id === id)?.name ?? id}`;
    if (kind === 'profile') return L.profiles.find((x) => x.id === id)?.name ?? id;
    if (kind === 'risk') return `risk ${id}`;
    if (kind === 'aspect') return L.aspects.find((x) => x.id === id)?.name ?? id;
    if (kind === 'els') return 'the affected elements';
    return id;
  };
  const badges = useMemo(() => aspectBadges(analysis), [analysis]);
  const aspects = analysis.landscape.aspects ?? [];
  /**
   * Systems view, C4-style: every system starts closed (one box each); opening one shows its
   * components, together with the boxes of parts it shares with other systems.
   */
  const systemGroups = (open: string | null) =>
    new Set(systemView(base, open).landscape.zones.filter((z) => !(open && z.display?.systems.length === 1 && z.display.systems[0] === open)).map((z) => z.id));
  const isSystemId = (id: string | null): id is string => !!id && base.landscape.systems.some((s) => s.id === id);
  const switchView = (v: ViewMode) => {
    setViewMode(v);
    setCollapsed(v === 'systems' ? systemGroups(isSystemId(systemFocus) ? systemFocus : null) : defaultCollapsed(base));
    setRefit(true);
    setSelection(null);
    setAspectFocus(null);
    // each view opens the panels that matter for it
    setShowSystems(v !== 'servers');
    if (v === 'servers') setBottom('flows');
    else if (bottom === 'flows') setBottom('checks');
  };
  /** What a focus key (system id, "process:<id>", "risk:<id>") highlights. */
  // (a function declaration: hoisted, the isolated focus above needs it)
  function focusTargets(key: string | null): { members: string[]; systems: string[] } {
    if (!key) return { members: [], systems: [] };
    const l = analysis.landscape;
    const sysMembers = (ids: string[]) => ids.flatMap((sid) => l.systems.find((x) => x.id === sid)?.members ?? []);
    if (key.startsWith('process:')) {
      const p = l.processes.find((x) => x.id === key.slice(8));
      return { members: sysMembers(p?.systems ?? []), systems: p?.systems ?? [] };
    }
    if (key.startsWith('role:') || key.startsWith('profile:')) {
      const roles = key.startsWith('role:') ? l.roles.filter((r) => r.id === key.slice(5)) : l.roles.filter((r) => r.profiles.includes(key.slice(8)));
      const profs = key.startsWith('profile:') ? l.profiles.filter((p) => p.id === key.slice(8)) : l.profiles.filter((p) => roles.some((r) => r.profiles.includes(p.id)));
      return { members: [...new Set([...profs.flatMap((p) => p.elements), ...roles.flatMap((r) => r.access.map((t) => t.split(':')[0]))])], systems: [] };
    }
    if (key.startsWith('els:')) {
      const ids = key.slice(4).split(',').filter(Boolean);
      const sys = ids.filter((x) => x.startsWith('system:')).map((x) => x.slice(7));
      return { members: [...ids.filter((x) => !x.startsWith('system:')).map((x) => analysis.view?.map?.[x] ?? x), ...sysMembers(sys)], systems: sys };
    }
    if (key.startsWith('risk:')) {
      const r = l.risks.find((x) => x.id === key.slice(5));
      if (!r) return { members: [], systems: [] };
      const fromFindings = analysis.findings.filter((f) => f.risk === r.id).flatMap((f) => f.refs).filter((x) => l.elements.some((e) => e.id === x));
      return { members: [...new Set([...r.elements, ...fromFindings, ...sysMembers(r.systems)])], systems: r.systems };
    }
    return { members: sysMembers([key]), systems: [key] };
  }
  const focusSystem = (id: string | null) => {
    setSystemFocus(id);
    setAspectFocus(null);
    setSelection(null);
    const t = focusTargets(id);
    if (viewMode === 'systems') {
      // drill in: open this system (and what it shares), close the others
      setCollapsed((prev) => {
        const s = new Set([...prev].filter((x) => !x.startsWith('sys~')));
        systemGroups(isSystemId(id) ? id : null).forEach((g) => s.add(g));
        return s;
      });
      setRefit(true);
    } else if (display.isolate) {
      setRefit(true); // the diagram is rebuilt with only these parts – fit once it is there
    } else if (t.members.length) {
      // the system's own box(es) in the systems view, else its members wherever they run
      const groups = analysis.landscape.zones.filter((z) => z.display?.systems.some((s) => t.systems.includes(s))).map((z) => z.id);
      const ids = t.members.filter((m) => tree.has(m)).map((m) => representative(tree, collapsed, m));
      canvas.current?.focusMany([...groups, ...ids]);
    }
  };
  const focusAspect = (id: string | null) => {
    setSystemFocus(null);
    setAspectFocus(id);
    setSelection(null);
    if (id) setAspectsOn((prev) => new Set([...prev, id]));
    if (display.isolate) setRefit(true);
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

  // re-fit after the level of detail or the system filter changed
  // (fit once the *next* layout has arrived – the current one is still the old picture)
  const elkNow = useRef(elk);
  elkNow.current = elk;
  const refitAfter = useRef<ElkNode | null | undefined>(undefined);
  const setRefit = (_: true) => {
    refitAfter.current = elkNow.current;
  };
  const firstFilter = useRef(true);
  useEffect(() => {
    if (firstFilter.current) firstFilter.current = false;
    else setRefit(true);
  }, [filter]);
  // entering or leaving an isolated focus rebuilds the diagram → fit it once it is there
  const firstFocus = useRef(true);
  useEffect(() => {
    if (firstFocus.current) firstFocus.current = false;
    else setRefit(true);
  }, [focusSet]);
  useEffect(() => {
    if (elk && refitAfter.current !== undefined && elk !== refitAfter.current) {
      refitAfter.current = undefined;
      canvas.current?.fit();
    }
  }, [elk]);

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
      for (const r of new Set(f.refs)) {
        if (!byRef.has(r)) byRef.set(r, []);
        byRef.get(r)!.push(f);
      }
      if (f.accepted) continue; // covered by an accepted risk – listed, but not a problem
      counts[f.severity]++;
      for (const r of new Set(f.refs)) {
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
      const sysHits = analysis.landscape.systems.filter((s) => s.name.toLowerCase().includes(q) || s.id.includes(q)).flatMap((s) => s.members).filter((x) => tree.has(x)).map(rep);
      hits.push(...sysHits);
      const zones = analysis.landscape.zones.filter((z) => [z.id, z.name, ...z.cidrs, z.vlan ? `vlan ${z.vlan}` : ''].some((v) => v.toLowerCase().includes(q))).map((z) => z.id);
      return { nodes: withAncestors([...hits, ...zones]), edges: new Set(), hot: new Set(hits) };
    }
    const sf = focusTargets(systemFocus);
    if (sf.members.length && !selection) {
      const ids = sf.members.filter((x) => tree.has(x)).map(rep);
      const es = edges.filter((e) => e.connections.some((c) => ids.includes(rep(c.from)) || ids.includes(rep(c.to))));
      return { nodes: withAncestors([...ids, ...es.flatMap((e) => [e.source, e.target])]), edges: new Set(es.map((e) => e.id)), hot: new Set(ids) };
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
  }, [query, selection, mode, analysis, tree, collapsed, edges, edgeMap, ix, types, aspects, aspectFocus, aspectsOn, systemFocus]);

  // ----------------------------------------------------------- actions
  /** In the systems view a click on a closed system opens it (C4: zoom into the system). */
  const selectNode = (sel: Selection) => {
    const z = sel?.kind === 'node' && viewMode === 'systems' && collapsed.has(sel.id) ? analysis.landscape.zones.find((x) => x.id === sel.id) : undefined;
    if (z?.display?.systems.length === 1) {
      focusSystem(z.display.systems[0]); // drill in; a second click shows the details
      return;
    } else if (z) {
      toggle(z.id);
      setRefit(true);
    }
    setSelection(sel);
  };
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
    if (viewMode === 'systems' && level === 'zones' && systemFocus) setSystemFocus(null); // back to the overview
    const s = new Set<string>();
    for (const n of tree.values()) {
      if (n.id === ROOT || !n.children.length) continue;
      const hasSubZones = n.children.some((c) => tree.get(c)?.kind === 'zone');
      if (level === 'zones' && n.kind === 'zone' && !hasSubZones) s.add(n.id);
      if (level === 'systems' && n.kind === 'element') s.add(n.id);
    }
    setCollapsed(s);
    setRefit(true);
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

  const visibleFindings = analysis.findings.filter((f) => sevFilter.has(f.severity) && (showAccepted || !f.accepted));
  const acceptedCount = analysis.findings.filter((f) => f.accepted).length;
  const openRisks = base.landscape.risks.filter((r) => !r.accepted && r.status !== 'closed').length;
  const riskMap = useMemo(() => new Map(base.landscape.risks.map((r) => [r.id, r])), [base]);
  const tint = useMemo(() => {
    const m = new Map<string, string>();
    if (!ciaColor) return m;
    for (const e of analysis.landscape.elements) if (e.cia) m.set(e.id, CIA_COLOR[e.cia[ciaColor]]);
    return m;
  }, [analysis, ciaColor]);
  const live = useMemo(() => (display.live ? liveMarks(analysis, base) : new Map()), [analysis, base, display.live]);
  const ops = base.ops;
  const firing = ops?.monitoring?.alerts.filter((a) => a.state === 'firing').length ?? 0;
  const downCount = ops?.monitoring?.targets.filter((t) => t.health === 'down').length ?? 0;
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
        <div className="group views">
          <button className={viewMode === 'network' ? 'active' : ''} onClick={() => switchView('network')} title="Where everything runs: zones / VLANs, hosts, components">
            <HtmlIcon name="network" size={14} /> Network
          </button>
          <button className={viewMode === 'systems' ? 'active' : ''} onClick={() => switchView('systems')} title="Logical: systems and their components, shared parts in their own box">
            <HtmlIcon name="layout-grid" size={14} /> Systems
          </button>
          <button className={viewMode === 'servers' ? 'active' : ''} onClick={() => switchView('servers')} title="Server-to-server traffic and the firewall rules it needs">
            <HtmlIcon name="server" size={14} /> Servers
          </button>
        </div>
        <div className="group" title="Level of detail">
          <button onClick={() => setLevel('zones')} title={viewMode === 'systems' ? 'All systems closed – one box each, with the traffic between them. Click a system to open it.' : 'Only zones – shows zone-to-zone traffic'}>
            {viewMode === 'systems' ? 'Overview' : 'Zones'}
          </button>
          {viewMode === 'network' && (
            <button onClick={() => setLevel('systems')} title="Collapse hosts, clusters and namespaces">
              Hosts
            </button>
          )}
          <button onClick={() => setLevel('all')} title="Expand everything">
            All
          </button>
        </div>
        <div className="group">
          <button className={mode === 'exposure' ? 'active danger' : ''} onClick={() => setMode((m) => (m === 'exposure' ? 'all' : 'exposure'))} title="Highlight what is reachable from the internet and what those elements talk to">
            🌐 Attack surface
          </button>
        </div>
        <div className="group display-menu">
          <button className={showDisplay ? 'active' : ''} onClick={() => setShowDisplay((x) => !x)} title="What the diagram shows">
            <HtmlIcon name="sliders-horizontal" size={14} /> Display{preset ? `: ${preset}` : ''} ▾
          </button>
          {showDisplay && (
            <div className="dropdown" onMouseLeave={() => setShowDisplay(false)}>
              <div className="seg">
                {(['simple', 'detailed'] as DetailLevel[]).map((k) => (
                  <button key={k} className={preset === k ? 'active' : ''} onClick={() => updateDisplay({ ...PRESETS[k] })}>
                    {k}
                  </button>
                ))}
              </div>
              {(Object.keys(DISPLAY_LABEL) as Array<keyof Display>)
                .filter((k) => k !== 'live' || ops)
                .map((k) => (
                  <label key={k}>
                    <input type="checkbox" checked={display[k]} onChange={() => updateDisplay({ ...display, [k]: !display[k] })} /> {DISPLAY_LABEL[k]}
                  </label>
                ))}
              {l.processes.length > 0 && (
                <div className="row" title="Colour elements by their protection needs (from the business processes)">
                  Colour by
                  <div className="seg">
                    {([null, 'c', 'i', 'a'] as Array<CiaDim | null>).map((d) => (
                      <button key={d ?? 'none'} className={ciaColor === d ? 'active' : ''} onClick={() => setCiaColor(d)} title={d ? { c: 'Confidentiality', i: 'Integrity', a: 'Availability' }[d] : 'Kind'}>
                        {d ? d.toUpperCase() : 'kind'}
                      </button>
                    ))}
                  </div>
                </div>
              )}
              <div className="row">
                Direction
                <div className="seg">
                  <button className={direction === 'RIGHT' ? 'active' : ''} onClick={() => setDirection('RIGHT')}>
                    ⇢ right
                  </button>
                  <button className={direction === 'DOWN' ? 'active' : ''} onClick={() => setDirection('DOWN')}>
                    ⇣ down
                  </button>
                </div>
              </div>
              <div className="row">
                <button className="link" onClick={exportSvg}>
                  ⤓ Export SVG
                </button>
                <button className="link" onClick={() => updateDisplay(null)} title="Forget the choice of this browser and use the model's default (diagram.detail)">
                  reset
                </button>
              </div>
            </div>
          )}
        </div>
        {viewMode === 'servers' && (
          <button className={`flows-btn ${bottom === 'flows' ? 'active' : ''}`} onClick={() => setBottom((b) => (b === 'flows' ? null : 'flows'))}>
            <HtmlIcon name="brick-wall" size={14} /> Needed rules
          </button>
        )}
        <div className="group">
          <button
            className={`flows-btn ${bottom === 'ops' ? 'active' : ''}`}
            onClick={() => setBottom((b) => (b === 'ops' ? null : 'ops'))}
            title={ops ? `Live status – GLPI ${age(ops.age.glpi)}, Prometheus ${age(ops.age.monitoring)}` : 'No live status loaded (npm run sync)'}
          >
            <HtmlIcon name="activity" size={14} /> Ops
            {firing + downCount > 0 && <span className="gap-count">{firing + downCount}</span>}
          </button>
        </div>
        {l.risks.length > 0 && (
          <button className={`flows-btn ${bottom === 'risks' ? 'active' : ''}`} onClick={() => setBottom((b) => (b === 'risks' ? null : 'risks'))} title="Risk register">
            <HtmlIcon name="shield-exclamation-point" size={14} /> Risks
            {openRisks > 0 && <span className="gap-count">{openRisks}</span>}
          </button>
        )}
        <button className={`counts ${counts.error ? 'has-errors' : ''}`} onClick={() => setBottom((b) => (b === 'checks' ? null : 'checks'))}>
          <span style={{ color: SEVERITY_COLOR.error }}>
            {SEVERITY_ICON.error} {counts.error}
          </span>
          <span style={{ color: SEVERITY_COLOR.warning }}>
            {SEVERITY_ICON.warning} {counts.warning}
          </span>
          <span style={{ color: SEVERITY_COLOR.info }}>
            {SEVERITY_ICON.info} {counts.info}
          </span>
          {acceptedCount > 0 && <span className="muted" title="covered by accepted risks">✓ {acceptedCount}</span>}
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
          tint={tint}
          live={live}
          display={display}
          insetRight={selection ? 400 : 0}
          insetLeft={54 + (showSystems || showAccess || showAspects || showLegend ? 342 : 0)}
          fitKey={viewMode}
          onSelect={selectNode}
          onToggle={toggle}
        />

        {(focusSet || (viewMode === 'systems' && isSystemId(systemFocus))) && (
          <div className="filter-banner focus">
            {viewMode === 'systems' && isSystemId(systemFocus) ? (
              <>
                <button className="link" onClick={() => focusSystem(null)}>
                  All systems
                </button>
                › <b>{focusLabel(focusKey!)}</b>
              </>
            ) : (
              <>
                Showing only <b>{focusLabel(focusKey!)}</b>
              </>
            )}
            {focusSet && (
              <label>
                <input type="checkbox" checked={filter.neighbours} onChange={() => setFilter((f) => ({ ...f, neighbours: !f.neighbours }))} /> with neighbours
              </label>
            )}
            <button className="link" onClick={() => (focusSystem(null), focusAspect(null))}>
              show everything
            </button>
          </div>
        )}
        {!focusSet && (filterActive || markedHidden > 0) && (
          <div className="filter-banner">
            {filter.only.size > 0 && (
              <>
                Only <b>{[...filter.only].map(sysName).join(', ')}</b>
                <label>
                  <input type="checkbox" checked={filter.neighbours} onChange={() => setFilter((f) => ({ ...f, neighbours: !f.neighbours }))} /> with neighbours
                </label>
              </>
            )}
            {filter.only.size === 0 && filter.hidden.size > 0 && (
              <>
                Hidden: <b>{[...filter.hidden].map(sysName).join(', ')}</b>
              </>
            )}
            {markedHidden > 0 && (
              <label title='Elements marked "layout: { hidden: true }" in the YAML'>
                <input type="checkbox" checked={filter.showHidden} onChange={() => setFilter((f) => ({ ...f, showHidden: !f.showHidden }))} /> show {markedHidden} hidden
              </label>
            )}
            {(filter.only.size > 0 || filter.hidden.size > 0) && (
              <button className="link" onClick={resetFilter}>
                show all
              </button>
            )}
          </div>
        )}
        <nav className="rail">
          {analysis.landscape.systems.length > 0 && (
            <button onClick={() => setShowSystems((s) => !s)} className={showSystems ? 'active' : ''} title="Systems and business processes">
              <HtmlIcon name="layout-grid" size={16} />
              <span>Systems</span>
            </button>
          )}
          {base.landscape.roles.length > 0 && (
            <button onClick={() => setShowAccess((s) => !s)} className={showAccess ? 'active' : ''} title="Roles and device profiles">
              <HtmlIcon name="users" size={16} />
              <span>Access</span>
            </button>
          )}
          {aspects.length > 0 && (
            <button onClick={() => setShowAspects((s) => !s)} className={showAspects ? 'active' : ''} title="SOC, AD, monitoring, backup … – concerns that touch many systems">
              <HtmlIcon name="layers" size={16} />
              <span>Cross</span>
            </button>
          )}
          <button onClick={() => setShowLegend((s) => !s)} className={showLegend ? 'active' : ''} title="Legend and connection-type filter">
            <HtmlIcon name="info" size={16} />
            <span>Legend</span>
          </button>
        </nav>
        <div className="zoom-ctl" style={selection ? { right: 414 } : undefined}>
          <button onClick={() => canvas.current?.zoom(1 / 1.25)} title="Zoom out (wheel)">
            −
          </button>
          <button onClick={() => canvas.current?.zoom(1.25)} title="Zoom in (wheel)">
            +
          </button>
          <button onClick={() => canvas.current?.fit()} title="Fit to screen (F)">
            ⤢
          </button>
        </div>
        <div className="left-panels">
        {showSystems && analysis.landscape.systems.length > 0 && (
          <div className="panel aspects">
            <div className="panel-head">
              <h4>Systems</h4>
              {systemFocus && (
                <button className="link small" onClick={() => focusSystem(null)}>
                  clear focus
                </button>
              )}
              <button className="close" onClick={() => setShowSystems(false)}>
                ✕
              </button>
            </div>
            {base.landscape.systems.map((s) => {
              const shared = base.landscape.elements.filter((e) => e.systems.includes(s.id) && e.systems.length > 1).length;
              return (
                <div key={s.id} className={`aspect-row${systemFocus === s.id ? ' focused' : ''}`}>
                  <button className="aspect-name" onClick={() => focusSystem(systemFocus === s.id ? null : s.id)} title={s.description ?? 'Highlight members'}>
                    <HtmlIcon name={s.icon} fallback="layout-grid" size={13} color={s.color} tile />
                    <span>
                      {s.name}
                      <span className="muted small">
                        {' '}
                        · {s.members.length} parts{shared ? ` · ${shared} shared` : ''}
                      </span>
                    </span>
                  </button>
                  {base.landscape.processes.length > 0 && <CiaChips cia={s.cia} a={base} small />}
                  <span className="sys-ctl">
                    <button
                      className={filter.only.has(s.id) ? 'active' : ''}
                      onClick={() => toggleSystem('only', s.id)}
                      title={filter.only.has(s.id) ? 'Stop showing only this system' : 'Show only this system (click more to add)'}
                    >
                      only
                    </button>
                    <button
                      className={filter.hidden.has(s.id) ? 'active' : ''}
                      onClick={() => toggleSystem('hidden', s.id)}
                      title={filter.hidden.has(s.id) ? 'Show this system again' : 'Hide this system (parts shared with other systems stay)'}
                    >
                      <HtmlIcon name={filter.hidden.has(s.id) ? 'eye-off' : 'eye'} size={12} />
                    </button>
                  </span>
                </div>
              );
            })}
            {base.landscape.processes.length > 0 && (
              <>
                <p className="small muted cia-legend">
                  Protection needs: <span style={{ color: CIA_COLOR.normal }}>■ normal</span> <span style={{ color: CIA_COLOR.high }}>■ high</span>{' '}
                  <span style={{ color: CIA_COLOR['very-high'] }}>■ very high</span>
                </p>
                <h4>Business processes</h4>
                {base.landscape.processes.map((p) => (
                  <div key={p.id} className={`aspect-row${systemFocus === 'process:' + p.id ? ' focused' : ''}`}>
                    <button
                      className="aspect-name"
                      onClick={() => focusSystem(systemFocus === 'process:' + p.id ? null : 'process:' + p.id)}
                      title={`${p.description ?? ''}\nowner: ${p.owner ?? '–'} · ${p.hours ?? ''}${p.rto ? ` · RTO ${p.rto}` : ''}${p.rpo ? ` · RPO ${p.rpo}` : ''}`}
                    >
                      <HtmlIcon name="workflow" size={13} color="#475569" tile />
                      <span>
                        {p.name}
                        <span className="muted small"> · {p.systems.map((x) => base.landscape.systems.find((y) => y.id === x)?.name ?? x).join(', ')}</span>
                      </span>
                    </button>
                    <CiaChips cia={p.cia} small />
                  </div>
                ))}
              </>
            )}
          </div>
        )}
        {showAccess && base.landscape.roles.length > 0 && (
          <div className="panel aspects">
            <div className="panel-head">
              <h4>Roles</h4>
              {systemFocus && /^(role|profile):/.test(systemFocus) && (
                <button className="link small" onClick={() => focusSystem(null)}>
                  clear focus
                </button>
              )}
              <button className="close" onClick={() => setShowAccess(false)}>
                ✕
              </button>
            </div>
            {base.landscape.roles.map((r) => (
              <div key={r.id} className={`aspect-row${systemFocus === 'role:' + r.id ? ' focused' : ''}`}>
                <button className="aspect-name" onClick={() => focusSystem(systemFocus === 'role:' + r.id ? null : 'role:' + r.id)} title={`${r.group ?? ''}\n${r.access.join('\n')}`}>
                  <HtmlIcon name={r.privileged ? 'user-cog' : 'user'} size={13} color={r.privileged ? '#dc2626' : '#475569'} tile />
                  <span>
                    {r.name}
                    <span className="muted small">
                      {' '}
                      · {r.access.length} access · {r.profiles.map((p) => base.landscape.profiles.find((x) => x.id === p)?.name ?? p).join(', ')}
                    </span>
                  </span>
                </button>
              </div>
            ))}
            <h4>Device profiles</h4>
            {base.landscape.profiles.map((p) => (
              <div key={p.id} className={`aspect-row${systemFocus === 'profile:' + p.id ? ' focused' : ''}`}>
                <button className="aspect-name" onClick={() => focusSystem(systemFocus === 'profile:' + p.id ? null : 'profile:' + p.id)}>
                  <HtmlIcon name={KIND_ICON[p.kind]} size={13} color={KIND_COLOR[p.kind] ?? '#475569'} tile />
                  <span>
                    {p.name}
                    <span className="muted small">
                      {' '}
                      · {p.shared ? 'shared' : `${p.roles.length} roles`}
                      {p.level ? ` · baseline ${p.level.replace('-', ' ')}` : ''}
                    </span>
                    {p.missing.length > 0 && <span className="gap-count"> {p.missing.length} missing</span>}
                  </span>
                </button>
              </div>
            ))}
          </div>
        )}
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

        {bottom === 'flows' && analysis.view?.flows && (
          <FlowsPanel
            analysis={analysis}
            base={base}
            filter={flowFilter}
            setFilter={setFlowFilter}
            onClose={() => setBottom(null)}
            onPick={(flowId) => {
              const e = edges.find((x) => x.connections.some((c) => c.id === flowId));
              if (e) {
                setSelection({ kind: 'edge', id: e.id });
                setPendingFocus(e.target);
              }
            }}
          />
        )}
        {bottom === 'risks' && (
          <RisksPanel
            analysis={base}
            onClose={() => setBottom(null)}
            onPick={(r: Risk) => focusSystem(systemFocus === 'risk:' + r.id ? null : 'risk:' + r.id)}
          />
        )}
        {bottom === 'ops' && (
          <OpsPanel
            analysis={base}
            onClose={() => setBottom(null)}
            onPick={(ids) => {
              if (!ids.length) return;
              const key = 'els:' + ids.join(',');
              focusSystem(systemFocus === key ? null : key);
            }}
          />
        )}
        {bottom === 'checks' && (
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
              {acceptedCount > 0 && (
                <label className="small" title="Findings covered by an accepted risk">
                  <input type="checkbox" checked={showAccepted} onChange={() => setShowAccepted((x) => !x)} />
                  <span className="ok-text">accepted ({acceptedCount})</span>
                </label>
              )}
              <button className="close" onClick={() => setBottom(null)}>
                ✕
              </button>
            </div>
            {visibleFindings.length === 0 ? <p className="muted small">Nothing to show 🎉</p> : <FindingList findings={visibleFindings} risks={riskMap} onClick={onFinding} />}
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
          onFocusSystem={(id) => focusSystem(id)}
          risks={riskMap}
          base={base}
          onClose={() => setSelection(null)}
        />
      </main>
      <KeyboardShortcuts onFit={() => canvas.current?.fit()} onEscape={() => (setSelection(null), setQuery(''), setAspectFocus(null), setSystemFocus(null))} />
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

function FlowsPanel({
  analysis,
  base,
  filter,
  setFilter,
  onClose,
  onPick,
}: {
  analysis: Analysis;
  base: Analysis;
  filter: FlowFilter;
  setFilter(f: FlowFilter): void;
  onClose(): void;
  onPick(flowId: string): void;
}) {
  const all = (analysis.view?.flows ?? []).filter((f) => f.filtered);
  const flows = all.filter((f) => (filter === 'all' ? true : filter === 'missing' ? f.status !== 'allowed' : f.status === 'allowed'));
  const missing = all.filter((f) => f.status !== 'allowed').length;
  const name = (id: string) => base.landscape.elements.find((e) => e.id === id)?.name ?? id;
  const download = () => {
    const blob = new Blob([flowsCsv(base, flows)], { type: 'text/csv' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'firewall-flows.csv';
    a.click();
  };
  return (
    <div className="panel findings-panel flows-panel">
      <div className="panel-head">
        <h4>Needed firewall rules</h4>
        <span className="small muted">
          {all.length} server flows cross a firewall · <span className={missing ? 'danger-text' : 'ok-text'}>{missing} not allowed</span>
        </span>
        <select value={filter} onChange={(e) => setFilter(e.target.value as FlowFilter)} className="small">
          <option value="all">all</option>
          <option value="missing">missing / denied</option>
          <option value="allowed">allowed</option>
        </select>
        <button className="small" onClick={download} title="Export as CSV, e.g. for a firewall change request">
          ⤓ CSV
        </button>
        <button className="close" onClick={onClose}>
          ✕
        </button>
      </div>
      <table className="tbl small flows">
        <thead>
          <tr>
            <th></th>
            <th>Source</th>
            <th>Destination</th>
            <th>Port</th>
            <th>Rule</th>
            <th>Needed by</th>
          </tr>
        </thead>
        <tbody>
          {flows.map((f) => (
            <tr key={f.id} onClick={() => onPick(f.id)} className="clickable">
              <td title={f.status}>{f.status === 'allowed' ? <span className="ok-text">✔</span> : <span className="danger-text">✖</span>}</td>
              <td>
                <b>{name(f.from)}</b>
                <div className="muted">{f.sources.join(' ')}</div>
              </td>
              <td>
                <b>{name(f.to)}</b>
                <div className="muted">{f.destinations.join(' ')}</div>
              </td>
              <td>
                <code>
                  {f.protocol}/{formatPorts(f.ports)}
                </code>
                <div className="muted">{f.apps.join('/')}</div>
              </td>
              <td>{f.rules.length ? f.rules.map((r) => <code key={r}>{r} </code>) : <span className="danger-text">missing</span>}</td>
              <td className="muted" title={f.via.join('\n')}>
                {f.via.length} conn.
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
