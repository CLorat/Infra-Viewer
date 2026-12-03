import Ajv from 'ajv';
import { readFileSync } from 'node:fs';
import { parse } from 'yaml';
import { describe, expect, it } from 'vitest';
import { analyzeFiles } from '../src/model/check';
import { findYamlFiles, loadLandscape } from '../src/model/load';
import { cidrContains, parsePorts, portsCover } from '../src/model/net';
import { requiredFlows, serverView, systemView } from '../src/model/views';
import type { FirewallRuleSpec, LandscapeFile } from '../src/model/types';

const base: LandscapeFile = {
  zones: [
    { id: 'internet', trust: 'untrusted', cidrs: ['0.0.0.0/0'] },
    { id: 'dmz', trust: 'low', cidrs: ['10.0.1.0/24'] },
    { id: 'app', trust: 'medium', cidrs: ['10.0.2.0/24'] },
    { id: 'data', trust: 'high', cidrs: ['10.0.3.0/24'], microsegmented: true },
  ],
  elements: [
    { id: 'user', kind: 'person', zone: 'internet' },
    { id: 'lb', zone: 'dmz', interfaces: [{ id: 'https', port: 443, exposure: 'public' }] },
    { id: 'api', zone: 'app', interfaces: [{ id: 'http', port: 8080 }, { id: 'admin', port: 9000 }] },
    { id: 'db', zone: 'data', ip: '10.0.3.10', interfaces: [{ id: 'pg', port: 5432 }] },
    { id: 'db2', zone: 'data', ip: '10.0.3.11', interfaces: [{ id: 'pg', port: 5432 }] },
  ],
  connections: [
    { from: 'user', to: 'lb:https', encrypted: true },
    { from: 'lb', to: 'api:http', encrypted: true },
    { from: 'api', to: 'db', encrypted: true },
  ],
};
const rules: FirewallRuleSpec[] = [
  { id: 'r1', from: 'internet', to: 'lb', ports: 443 },
  { id: 'r2', from: 'lb', to: 'api', ports: 8080 },
  { id: 'r3', from: 'api', to: 'db', ports: 5432 },
];

const run = (extra: Partial<LandscapeFile> = {}, fw = rules) =>
  analyzeFiles([{ file: 'base.yaml', data: { ...base, firewall: fw } }, { file: 'extra.yaml', data: extra }]);
const codes = (a: ReturnType<typeof run>) => a.findings.filter((f) => f.severity !== 'info').map((f) => f.code);

describe('net helpers', () => {
  it('parses ports', () => {
    expect(parsePorts('80, 443')).toEqual([{ from: 80, to: 80 }, { from: 443, to: 443 }]);
    expect(parsePorts([22, '8000-8010'])).toEqual([{ from: 22, to: 22 }, { from: 8000, to: 8010 }]);
    expect(parsePorts(undefined)).toEqual([]);
    expect(() => parsePorts('99999')).toThrow();
  });
  it('covers ports', () => {
    expect(portsCover(parsePorts('8000-8100'), parsePorts(8080))).toBe(true);
    expect(portsCover(parsePorts(443), parsePorts(80))).toBe(false);
    expect(portsCover([], parsePorts(80))).toBe(true);
  });
  it('compares CIDRs', () => {
    expect(cidrContains('10.0.0.0/16', '10.0.3.10')).toBe(true);
    expect(cidrContains('10.0.0.0/16', '10.1.0.0/24')).toBe(false);
    expect(cidrContains('0.0.0.0/0', '192.168.1.1')).toBe(true);
  });
});

describe('firewall checks', () => {
  it('accepts a consistent landscape', () => {
    expect(codes(run())).toEqual([]);
  });

  it('reports a connection without firewall rule', () => {
    const a = run({}, rules.filter((r) => r.id !== 'r3'));
    expect(codes(a)).toContain('connection-not-allowed');
  });

  it('honours deny rules (first match)', () => {
    const a = run({}, [{ id: 'd1', from: 'app', to: 'data', action: 'deny' }, ...rules]);
    expect(codes(a)).toContain('connection-denied');
  });

  it('checks traffic inside micro-segmented zones', () => {
    const a = run({ connections: [{ from: 'db', to: 'db2', encrypted: true }] });
    expect(codes(a)).toContain('connection-not-allowed');
  });

  it('does not filter traffic inside a normal zone', () => {
    const a = run({ elements: [{ id: 'worker', zone: 'app' }], connections: [{ from: 'worker', to: 'api:admin' }] });
    expect(codes(a)).toEqual([]);
  });

  it('flags unused rules', () => {
    const a = run({}, [...rules, { id: 'r9', from: 'dmz', to: 'db', ports: 5432 }]);
    expect(a.findings.find((f) => f.code === 'unused-rule')?.refs).toContain('r9');
  });

  it('flags rules that open more interfaces than needed', () => {
    const a = run({}, [rules[0], { id: 'r2', from: 'lb', to: 'app', ports: '8000-9000' }, rules[2]]);
    expect(codes(a)).toContain('overbroad-rule'); // api:admin also opened
    expect(codes(a)).toContain('overbroad-ports');
  });

  it('detects interfaces exposed to the internet beyond their declared exposure', () => {
    const a = run({}, [...rules, { id: 'oops', from: 'any', to: 'api', ports: 9000 }]);
    const f = a.findings.find((x) => x.code === 'over-exposed');
    expect(f?.severity).toBe('error');
    expect(f?.refs).toEqual(['oops', 'api']);
    expect(a.exposed.api.interfaces).toEqual(['admin']);
  });

  it('treats unknown public CIDRs as untrusted sources', () => {
    const a = run({}, [...rules, { id: 'vendor', from: '203.0.113.0/24', to: 'db', ports: 5432 }]);
    expect(codes(a)).toContain('over-exposed');
  });

  it('flags connections that violate declared exposure', () => {
    const a = run({ connections: [{ from: 'user', to: 'api:http', encrypted: true }] }, [...rules, { id: 'r5', from: 'internet', to: 'api', ports: 8080 }]);
    expect(codes(a)).toContain('exposure-violation');
  });

  it('flags any-port rules from the internet as errors', () => {
    const a = run({}, [...rules, { id: 'wide', from: 'internet', to: 'lb' }]);
    expect(a.findings.find((f) => f.code === 'any-port-rule')?.severity).toBe('error');
  });

  it('flags shadowed rules', () => {
    const a = run({}, [...rules, { id: 'dup', from: 'app', to: 'data', ports: 5432 }]);
    expect(a.findings.find((f) => f.code === 'shadowed-rule')?.refs).toEqual(['dup']);
  });
});

describe('policies', () => {
  it('enforces deny policies on connections and rules', () => {
    const a = run({ policies: [{ id: 'p1', deny: { from: 'dmz', to: 'data' } }] }, [...rules, { id: 'bad', from: 'lb', to: 'db', ports: 5432 }]);
    expect(a.findings.filter((f) => f.code === 'policy-violation').map((f) => f.refs)).toContainEqual(['bad', 'p1']);
  });
  it('enforces encryption policies', () => {
    const a = run({ policies: [{ id: 'tls', requireEncryption: { from: 'app', to: 'data' } }], connections: [{ from: 'api', to: 'db2', encrypted: false }] }, [
      ...rules,
      { id: 'r4', from: 'api', to: 'db2', ports: 5432 },
    ]);
    expect(codes(a)).toContain('policy-violation');
  });
});

describe('file shares', () => {
  it('does not flag other shares on the same port as over-broad', () => {
    const a = run(
      {
        elements: [{ id: 'fs', kind: 'fileshare', zone: 'data', ip: '10.0.3.50', interfaces: [{ id: 'finance', port: 445 }, { id: 'public', port: 445 }] }],
        connections: [{ from: 'api', to: 'fs:finance', access: 'write', encrypted: true }],
      },
      [...rules, { id: 'smb', from: 'api', to: 'fs', ports: 445 }],
    );
    expect(codes(a)).toEqual([]);
    expect(a.landscape.connections.find((c) => c.to === 'fs')?.access).toBe('write');
  });
});

describe('cross-cutting aspects', () => {
  const siem = {
    zones: [{ id: 'sec', trust: 'restricted' as const, cidrs: ['10.0.9.0/24'] }],
    elements: [
      { id: 'siem', kind: 'security' as const, zone: 'sec', interfaces: [{ id: 'syslog', port: 6514 }] },
      { id: 'mon', kind: 'monitoring' as const, zone: 'sec' },
    ],
  };
  it('generates push connections that need firewall rules', () => {
    const a = run({ ...siem, aspects: [{ id: 'log', target: 'siem:syslog', encrypted: true, members: { zones: ['dmz', 'app'] } }] });
    const gen = a.landscape.connections.filter((c) => c.aspect === 'log');
    expect(gen.map((c) => c.from).sort()).toEqual(['api', 'lb']);
    expect(a.findings.filter((f) => f.code === 'connection-not-allowed')).toHaveLength(2);
  });
  it('is satisfied by a zone-wide rule', () => {
    const a = run({ ...siem, aspects: [{ id: 'log', target: 'siem:syslog', encrypted: true, members: { zones: ['dmz', 'app'] } }] }, [
      ...rules,
      { id: 'logs', from: ['dmz', 'app'], to: 'siem', ports: 6514 },
    ]);
    expect(codes(a)).toEqual([]);
  });
  it('adds the pulled interface to members', () => {
    const a = run({
      ...siem,
      aspects: [{ id: 'node', target: 'mon', direction: 'pull', interface: { id: 'exporter', port: 9100 }, encrypted: true, members: { ids: ['db'] } }],
    }, [...rules, { id: 'scrape', from: 'mon', to: 'db', ports: 9100 }]);
    expect(a.landscape.elements.find((e) => e.id === 'db')?.interfaces.map((i) => i.id)).toContain('exporter');
    expect(codes(a)).toEqual([]);
  });
  it('reports gaps and honours opt-in / opt-out', () => {
    const a = run({
      ...siem,
      elements: [...siem.elements, { id: 'legacy', zone: 'app', tags: ['server'], aspects: ['!log'] }, { id: 'special', zone: 'data', aspects: ['log'] }],
      aspects: [{ id: 'log', members: { tags: ['server'] }, expect: { tags: ['server'] } }],
    });
    const asp = a.landscape.aspects[0];
    expect(asp.members).toEqual(['special']);
    expect(asp.gaps).toEqual(['legacy']);
    expect(codes(a)).toContain('aspect-gap');
  });
});

describe('model integrity', () => {
  it('reports unknown references and duplicate ids', () => {
    const a = run({ elements: [{ id: 'lb' }, { id: 'x', zone: 'nowhere' }], connections: [{ from: 'x', to: 'ghost' }] });
    expect(codes(a)).toEqual(expect.arrayContaining(['duplicate-id', 'unknown-ref']));
  });
  it('requires an interface when the target has several', () => {
    const a = run({ connections: [{ from: 'lb', to: 'api' }] });
    expect(codes(a)).toContain('ambiguous-interface');
  });
  it('inherits zones from parents', () => {
    const a = run({ elements: [{ id: 'k8s', zone: 'app', children: [{ id: 'pod' }] }] });
    expect(a.landscape.elements.find((e) => e.id === 'pod')?.zone).toBe('app');
  });
});

describe('systems', () => {
  const sys: Partial<LandscapeFile> = {
    systems: [{ id: 'tms' }, { id: 'wms' }, { id: 'api' }],
    elements: [
      { id: 'tms-app', zone: 'app', systems: ['tms'], children: [{ id: 'tms-worker' }] },
      { id: 'printer', kind: 'printer', zone: 'app', systems: ['tms', 'wms'] },
    ],
  };
  it('lets one element belong to several systems and inherits membership', () => {
    const a = run(sys);
    expect(a.landscape.elements.find((e) => e.id === 'printer')?.systems).toEqual(['tms', 'wms']);
    expect(a.landscape.elements.find((e) => e.id === 'tms-worker')?.systems).toEqual(['tms']);
    expect(a.landscape.systems.find((s) => s.id === 'tms')?.members).toEqual(expect.arrayContaining(['tms-app', 'tms-worker', 'printer']));
  });
  it('keeps system ids apart from element ids', () => {
    expect(codes(run(sys))).not.toContain('duplicate-id'); // system "api" vs element "api"
  });
  it('reports unknown systems', () => {
    expect(codes(run({ elements: [{ id: 'x', zone: 'app', systems: ['nope'] }] }))).toContain('unknown-ref');
  });
  it('groups shared elements into a combined system box', () => {
    const v = systemView(run(sys));
    const shared = v.landscape.zones.find((z) => z.display?.systems.length === 2);
    expect(shared?.display?.systems).toEqual(['tms', 'wms']);
    expect(v.landscape.elements.find((e) => e.id === 'printer')?.zone).toBe(shared?.id);
  });
});

describe('server view', () => {
  const extra: Partial<LandscapeFile> = {
    elements: [
      { id: 'vm-a', kind: 'vm', zone: 'app', ip: '10.0.2.5', children: [{ id: 'svc1' }, { id: 'svc2' }] },
      { id: 'vm-b', kind: 'vm', zone: 'data', ip: '10.0.3.20', children: [{ id: 'store', interfaces: [{ id: 'pg', port: 5432 }] }] },
    ],
    connections: [
      { from: 'svc1', to: 'store', encrypted: true },
      { from: 'svc2', to: 'store', encrypted: true },
    ],
  };
  it('rolls component connections up to one server flow and finds the missing rule', () => {
    const { flows } = requiredFlows(run(extra));
    const f = flows.find((x) => x.from === 'vm-a' && x.to === 'vm-b');
    expect(f?.via).toHaveLength(2);
    expect(f?.status).toBe('missing');
    expect(f?.sources).toEqual(['10.0.2.5']);
  });
  it('marks the flow allowed once a rule exists', () => {
    const { flows } = requiredFlows(run(extra, [...rules, { id: 'r4', from: 'vm-a', to: 'vm-b', ports: 5432 }]));
    expect(flows.find((x) => x.from === 'vm-a' && x.to === 'vm-b')?.status).toBe('allowed');
  });
  it('shows hosted components on servers', () => {
    const v = serverView(run(extra));
    expect(v.view?.hosted?.['vm-a']?.map((h) => h.id)).toEqual(['svc1', 'svc2']);
    expect(v.landscape.elements.some((e) => e.id === 'svc1')).toBe(false);
  });
});

describe('example landscape', () => {
  it('matches the JSON schema', () => {
    const schema = JSON.parse(readFileSync('schema/landscape.schema.json', 'utf8'));
    const validate = new Ajv({ allErrors: true }).compile(schema);
    for (const file of findYamlFiles('landscape')) {
      const ok = validate(parse(readFileSync(file, 'utf8')));
      expect(validate.errors ?? [], file).toEqual([]);
      expect(ok).toBe(true);
    }
  });
  it('has no errors', () => {
    const a = loadLandscape('landscape');
    expect(a.findings.filter((f) => f.severity === 'error')).toEqual([]);
    expect(Object.keys(a.exposed)).toEqual(['reverse-proxy']);
  });
});
