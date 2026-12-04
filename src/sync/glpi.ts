import type { GlpiStatus, InventoryAsset, Ticket, TicketKind } from '../model/types.ts';

/**
 * Reads assets, IP addresses, operating systems, changes and problems through the
 * GLPI REST API (`apirest.php`, GLPI 10 and 11). Needs an API client (App-Token)
 * and a user token of a read-only API user.
 */
export interface GlpiOptions {
  url: string;
  appToken?: string;
  userToken: string;
  itemtypes?: string[];
  /** Also read open incidents linked to assets (can be many). */
  incidents?: boolean;
  /** Keep solved / closed tickets this many days (default 90). */
  keepDays?: number;
  fetch?: typeof fetch;
  now?: Date;
}

export const DEFAULT_ITEMTYPES = ['Computer', 'NetworkEquipment', 'Printer', 'Peripheral', 'Phone'];
const PAGE = 500;

type Row = Record<string, unknown>;

/** CommonITILObject status values. */
const STATUS: Record<number, string> = {
  1: 'new', 2: 'assigned', 3: 'planned', 4: 'waiting', 5: 'solved', 6: 'closed', 7: 'accepted',
  8: 'observed', 9: 'evaluation', 10: 'approval', 11: 'test', 12: 'qualification', 13: 'refused', 14: 'canceled',
};
const CHANGE_STATUS: Record<number, string> = { ...STATUS, 5: 'applied', 8: 'review' };
const DONE = new Set([5, 6, 13, 14]);
const PREFIX: Record<TicketKind, string> = { change: 'CHG', problem: 'PRB', incident: 'INC' };

const str = (v: unknown): string | undefined => {
  if (Array.isArray(v)) v = v[0];
  if (v === null || v === undefined || v === '' || v === 0 || v === '0') return undefined;
  return String(v).replace(/&#62;/g, '>').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
};

export async function fetchGlpi(o: GlpiOptions): Promise<GlpiStatus> {
  const f = o.fetch ?? fetch;
  const base = o.url.replace(/\/+$/, '').replace(/\/apirest\.php$/, '');
  const api = `${base}/apirest.php`;
  const appHeaders: Record<string, string> = o.appToken ? { 'App-Token': o.appToken } : {};

  const init = await f(`${api}/initSession`, { headers: { ...appHeaders, Authorization: `user_token ${o.userToken}` } });
  if (!init.ok) throw new Error(`GLPI initSession failed: HTTP ${init.status} ${await init.text().catch(() => '')}`.trim());
  const session = ((await init.json()) as { session_token?: string }).session_token;
  if (!session) throw new Error('GLPI initSession returned no session_token');
  const headers = { ...appHeaders, 'Session-Token': session };

  const all = async (itemtype: string, expand = true): Promise<Row[]> => {
    const out: Row[] = [];
    for (let start = 0; ; start += PAGE) {
      const r = await f(`${api}/${itemtype}/?range=${start}-${start + PAGE - 1}${expand ? '&expand_dropdowns=true' : ''}`, { headers });
      if (r.status === 400 && start > 0) break; // ERROR_RANGE_EXCEED_TOTAL
      if (!r.ok) throw new Error(`GLPI ${itemtype}: HTTP ${r.status} ${(await r.text().catch(() => '')).slice(0, 200)}`.trim());
      const rows = (await r.json()) as Row[];
      out.push(...rows);
      const total = Number(/\/(\d+)$/.exec(r.headers.get('Content-Range') ?? '')?.[1]);
      if (rows.length < PAGE || (total && out.length >= total)) break;
    }
    return out;
  };

  try {
    const itemtypes = o.itemtypes ?? DEFAULT_ITEMTYPES;
    const ipRows = await all('IPAddress', false);
    const ips = new Map<string, string[]>();
    for (const r of ipRows) {
      const ip = str(r.name);
      if (!ip || Number(r.is_deleted) || /^(127\.|::1$|fe80:)/i.test(ip)) continue;
      const k = `${r.mainitemtype}:${r.mainitems_id}`;
      ips.set(k, [...new Set([...(ips.get(k) ?? []), ip])]);
    }
    const osRows = await all('Item_OperatingSystem').catch(() => [] as Row[]);
    const os = new Map(osRows.map((r) => [`${r.itemtype}:${r.items_id}`, [str(r.operatingsystems_id), str(r.operatingsystemversions_id)].filter(Boolean).join(' ')]));

    const assets: InventoryAsset[] = [];
    for (const itemtype of itemtypes) {
      for (const r of await all(itemtype)) {
        if (Number(r.is_deleted) || Number(r.is_template)) continue;
        const key = (re: RegExp) => Object.keys(r).find((k) => re.test(k));
        const typeKey = key(/^[a-z]+types_id$/);
        const modelKey = key(/^[a-z]+models_id$/);
        const k = `${itemtype}:${r.id}`;
        assets.push({
          itemtype,
          id: Number(r.id),
          name: str(r.name) ?? `${itemtype}-${r.id}`,
          serial: str(r.serial),
          type: typeKey ? str(r[typeKey]) : undefined,
          model: modelKey ? str(r[modelKey]) : undefined,
          manufacturer: str(r.manufacturers_id),
          state: str(r.states_id),
          location: str(r.locations_id),
          user: str(r.users_id),
          group: str(r.groups_id),
          os: os.get(k) || undefined,
          ips: ips.get(k) ?? [],
          lastInventory: str(r.last_inventory_update),
          url: `${base}/front/${itemtype.toLowerCase()}.form.php?id=${r.id}`,
        });
      }
    }

    const now = (o.now ?? new Date()).getTime();
    const keep = (o.keepDays ?? 90) * 86_400_000;
    const tickets: Ticket[] = [];
    const readTickets = async (kind: TicketKind, itemtype: string, link: string, fk: string, filter?: (r: Row) => boolean) => {
      const rows = (await all(itemtype)).filter((r) => !Number(r.is_deleted) && (!filter || filter(r)));
      const links = await all(link, false);
      const items = new Map<number, Array<{ itemtype: string; id: number }>>();
      for (const l of links) {
        const id = Number(l[fk]);
        items.set(id, [...(items.get(id) ?? []), { itemtype: String(l.itemtype), id: Number(l.items_id) }]);
      }
      for (const r of rows) {
        const status = Number(r.status);
        const open = !DONE.has(status);
        const ended = str(r.closedate) ?? str(r.solvedate) ?? str(r.date_mod);
        if (!open && ended && now - Date.parse(ended) > keep) continue;
        tickets.push({
          kind,
          id: Number(r.id),
          ref: `${PREFIX[kind]}-${r.id}`,
          title: str(r.name) ?? '',
          status: (kind === 'change' ? CHANGE_STATUS : STATUS)[status] ?? String(status),
          open,
          priority: Number(r.priority) || undefined,
          date: str(r.date),
          due: str(r.time_to_resolve),
          solved: str(r.solvedate),
          url: `${base}/front/${itemtype.toLowerCase()}.form.php?id=${r.id}`,
          items: items.get(Number(r.id)) ?? [],
        });
      }
    };
    await readTickets('change', 'Change', 'Change_Item', 'changes_id');
    await readTickets('problem', 'Problem', 'Item_Problem', 'problems_id');
    if (o.incidents) await readTickets('incident', 'Ticket', 'Item_Ticket', 'tickets_id', (r) => Number(r.type) === 1 && !DONE.has(Number(r.status)));

    return { fetchedAt: new Date(now).toISOString(), url: base, assets, tickets };
  } finally {
    await f(`${api}/killSession`, { headers }).catch(() => undefined);
  }
}
