import { describe, expect, it } from 'vitest';
import { analyzeFiles } from '../src/model/check';
import { absoluteBoxes, buildEdges, buildTree, layout, visibleElements, type SystemFilter } from '../src/viewer/graph';
import type { ConnectionType, LandscapeFile } from '../src/model/types';

const model: LandscapeFile = {
  diagram: { direction: 'down', spacing: 'compact' },
  zones: [
    { id: 'a', cidrs: ['10.1.0.0/24'] },
    { id: 'b', cidrs: ['10.2.0.0/24'] },
    { id: 'c', cidrs: ['10.3.0.0/24'], layout: { after: 'b' } },
  ],
  systems: [{ id: 'shop' }, { id: 'wms' }, { id: 'old', layout: { hidden: true } }],
  elements: [
    { id: 'host', kind: 'host', zone: 'a', children: [{ id: 'web', systems: ['shop'] }, { id: 'pick', systems: ['wms'] }] },
    { id: 'db', zone: 'b', systems: ['shop', 'wms'] },
    { id: 'mon', zone: 'c', layout: { hidden: true, column: 'first' } },
    { id: 'legacy', zone: 'c', systems: ['old'] },
    { id: 'lonely', zone: 'b', layout: { after: ['nope'] } },
  ],
  connections: [
    { from: 'web', to: 'db' },
    { from: 'pick', to: 'db' },
    { from: 'mon', to: 'web', type: 'monitoring' },
  ],
};
const a = analyzeFiles([{ file: 'm.yaml', data: model }]);
const f = (o: Partial<SystemFilter> = {}): SystemFilter => ({ hidden: new Set(), only: new Set(), neighbours: true, showHidden: false, ...o });

describe('layout hints', () => {
  it('are parsed, with unknown references reported', () => {
    expect(a.landscape.diagram).toEqual({ direction: 'down', spacing: 'compact' });
    expect(a.landscape.zones.find((z) => z.id === 'c')!.layout).toMatchObject({ after: ['b'], before: [] });
    expect(a.landscape.systems.find((s) => s.id === 'old')!.hidden).toBe(true);
    expect(a.findings.find((x) => x.code === 'unknown-ref' && x.message.includes('"nope"'))).toBeTruthy();
  });

  it('"after" places a zone behind another one', async () => {
    const tree = buildTree(a);
    const view = { collapsed: new Set<string>(), types: new Set<ConnectionType>(['sync', 'monitoring']), aspects: new Set<string>(), direction: 'RIGHT' as const };
    const boxes = absoluteBoxes(await layout(a, tree, view, buildEdges(a, tree, view)));
    expect(boxes.get('c')!.x).toBeGreaterThan(boxes.get('b')!.x + boxes.get('b')!.w - 1);
  });
});

describe('system filter', () => {
  it('nothing filtered → null, but elements marked hidden count as a filter', () => {
    expect(visibleElements(a, f({ showHidden: true }))).toBeNull();
    expect(visibleElements(a, f())!.has('mon')).toBe(false);
  });

  it('hides a system, keeping parts shared with visible systems', () => {
    const v = visibleElements(a, f({ hidden: new Set(['shop']), showHidden: true }))!;
    expect(v.has('web')).toBe(false);
    expect(v.has('db')).toBe(true); // also wms
    expect(v.has('pick')).toBe(true);
    expect(v.has('mon')).toBe(true); // no system
  });

  it('shows only a system, with or without neighbours, and keeps the hosts', () => {
    const only = visibleElements(a, f({ only: new Set(['wms']), neighbours: false }))!;
    expect([...only].sort()).toEqual(['db', 'pick']);
    const tree = buildTree(a, only);
    expect(tree.has('host')).toBe(true); // runs pick
    expect(tree.has('web')).toBe(false);
    expect(tree.has('c')).toBe(false); // empty zone dropped
    const withN = visibleElements(a, f({ only: new Set(['wms']) }))!;
    expect(withN.has('web')).toBe(true); // talks to db
  });
});

describe('isolate (focus on a selection)', () => {
  it('shows the focused parts, plus neighbours if asked, even elements marked hidden', () => {
    const v = visibleElements(a, f({ focus: new Set(['pick', 'mon']), neighbours: false }))!;
    expect([...v].sort()).toEqual(['mon', 'pick']);
    const n = visibleElements(a, f({ focus: new Set(['pick']) }))!;
    expect([...n].sort()).toEqual(['db', 'pick']);
  });

  it('diagram.detail is read and validated', () => {
    const ok = analyzeFiles([{ file: 'm.yaml', data: { diagram: { detail: 'detailed' } } }]);
    expect(ok.landscape.diagram?.detail).toBe('detailed');
    const bad = analyzeFiles([{ file: 'm.yaml', data: { diagram: { detail: 'busy' } } as unknown as LandscapeFile }]);
    expect(bad.findings.some((x) => x.code === 'invalid-value')).toBe(true);
  });
});
