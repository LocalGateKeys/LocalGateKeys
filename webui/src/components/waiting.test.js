import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import ItemList from './ItemList.svelte';
import DetailPane from './DetailPane.svelte';
import ItemMenu from './ItemMenu.svelte';
import ImportSheet from './ImportSheet.svelte';
import BulkBar from './BulkBar.svelte';
import SwitchReport from './SwitchReport.svelte';

// Items waiting for Pro (spec 2026-12-01, L4/L8/L9): listed with metadata only, never copied.
afterEach(() => { delete window.pywebview; });

/** A bridge where every method answers { ok: true } unless overridden. */
function bridge(overrides = {}) {
  const calls = {};
  const api = new Proxy({}, {
    get: (_t, name) => {
      if (typeof name !== 'string' || name === 'then') return undefined; // not a thenable
      calls[name] ??= vi.fn(overrides[name] ?? (async () => ({ ok: true, names: [] })));
      return calls[name];
    },
  });
  window.pywebview = { api };
  return calls;
}

const WAITING_ROW = { ref: { source: 'credential', id: 'w1', kind: 'web' }, title: 'Etsy', username: 'alex@example.com',
  kind_label: 'Login', target: 'etsy.com', favorite: false, locked: true };
const FREE_ROW = { ref: { source: 'credential', id: 'a', kind: 'web' }, title: 'Alpha', username: 'al',
  kind_label: 'Login', target: 'alpha.com', favorite: false };

const listProps = (extra = {}) => ({ items: [WAITING_ROW, FREE_ROW], onselect: () => {}, onopen: vi.fn(), onmenu: () => {},
  onemptyaction: () => {}, ontrash: () => {}, oncopy: vi.fn(), oncopyfield: vi.fn(), ...extra });

describe('item list: waiting items', () => {
  it('blurs a waiting row under one "Pro required" pill; a normal row is not blurred', () => {
    render(ItemList, listProps());
    const row = screen.getByRole('option', { name: 'Etsy, Pro required' });
    const veil = row.querySelector('.veil');
    expect(veil).not.toBeNull();
    expect(veil).toHaveAttribute('aria-hidden', 'true'); // the blurred text is not read a second time
    expect(veil).toHaveTextContent('Etsy');
    const pills = row.querySelectorAll('.pill');
    expect(pills).toHaveLength(1);
    expect(pills[0]).toHaveTextContent('Pro required');
    const free = screen.getByRole('option', { name: /Alpha/ });
    expect(free.querySelector('.veil')).toBeNull();
    expect(free.querySelector('.pill')).toBeNull();
    expect(free).not.toHaveTextContent('Pro required');
    expect(free).not.toHaveAttribute('aria-label');
  });

  it('clicking a waiting row still selects it, which opens its detail', async () => {
    const onselect = vi.fn();
    render(ItemList, listProps({ onselect }));
    await fireEvent.click(screen.getByRole('option', { name: 'Etsy, Pro required' }));
    expect(onselect).toHaveBeenCalledWith(WAITING_ROW.ref);
  });

  it('a waiting row has no copy buttons, and Ctrl+C does nothing', async () => {
    const props = listProps({ selected: WAITING_ROW.ref });
    render(ItemList, props);
    expect(screen.getByRole('option', { name: 'Etsy, Pro required' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.queryByRole('button', { name: 'Copy password' })).toBeNull();
    await fireEvent.keyDown(screen.getByRole('listbox'), { key: 'c', ctrlKey: true });
    await fireEvent.keyDown(screen.getByRole('listbox'), { key: 'Enter' });
    expect(props.oncopy).not.toHaveBeenCalled();
    expect(props.onopen).not.toHaveBeenCalled();
  });

  it('a free item still copies with Ctrl+C', async () => {
    const props = listProps({ selected: FREE_ROW.ref });
    render(ItemList, props);
    expect(screen.getByRole('button', { name: 'Copy password' })).toBeInTheDocument();
    await fireEvent.keyDown(screen.getByRole('listbox'), { key: 'c', ctrlKey: true });
    expect(props.oncopy).toHaveBeenCalledWith(FREE_ROW.ref);
  });

  it('shows the waiting line once on top, opening the upgrade action', async () => {
    const onwaiting = vi.fn();
    render(ItemList, listProps({ waitingLine: '3 items are waiting. Get Pro to use them.', onwaiting }));
    const lines = screen.getAllByRole('button', { name: '3 items are waiting. Get Pro to use them.' });
    expect(lines).toHaveLength(1);
    await fireEvent.click(lines[0]);
    expect(onwaiting).toHaveBeenCalled();
  });
});

describe('item menu: waiting items', () => {
  it('offers only Favourite, Collections, Export and Delete', () => {
    render(ItemMenu, { item: WAITING_ROW, at: { x: 0, y: 0 }, cli: true, onpick: () => {}, onclose: () => {} });
    expect(screen.getAllByRole('menuitem').map((b) => b.textContent)).toEqual(['Add to favorites', 'Collections', 'Export', 'Delete…']);
  });
});

const WAITING_DETAIL = (canUse = true) => ({
  ok: true, kind: 'web', title: 'Etsy', subtitle: 'Login', locked: true, username: 'alex@example.com', target: 'etsy.com',
  origin: 'https://etsy.com', tags: [], favorite: false, fields: [], has_password: false, has_totp: false, notes: null,
  waiting: { banner: 'BANNER TEXT', free_places: canUse ? 1 : 0, can_use: canUse, free_line: canUse ? 'FREE LINE' : '',
    no_place: canUse ? '' : 'NO PLACE TEXT' },
  actions: canUse ? ['use_free_place', 'get_pro', 'export', 'trash'] : ['get_pro', 'export', 'trash'],
});

describe('detail pane: waiting items', () => {
  it('shows the banner, username without copy, and the allowed actions', async () => {
    bridge({ item_detail: async () => WAITING_DETAIL() });
    const onexport = vi.fn();
    render(DetailPane, { selected: WAITING_ROW.ref, onexport });
    const banner = await screen.findByRole('note');
    expect(banner).toHaveTextContent('BANNER TEXT');
    expect(screen.getByText('alex@example.com')).toBeInTheDocument();
    expect(screen.getByText('FREE LINE')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Copy/ })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Show' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Buy Pro' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Delete' })).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Export' }));
    expect(onexport).toHaveBeenCalledWith(WAITING_ROW.ref);
  });

  it('Use this item calls item_use_free_place, refreshes and says so', async () => {
    let used = false;
    const calls = bridge({
      item_detail: async () => (used ? WAITING_DETAIL(false) : WAITING_DETAIL()),
      item_use_free_place: async () => { used = true; return { ok: true, message: 'Etsy is ready to use.', notes: [] }; },
    });
    const seen = [];
    window.addEventListener('lgk', (e) => { if (e.detail.name === 'toast') seen.push(e.detail.detail); });
    const onchanged = vi.fn();
    render(DetailPane, { selected: WAITING_ROW.ref, onchanged });
    await fireEvent.click(await screen.findByRole('button', { name: 'Use this item' }));
    await waitFor(() => expect(onchanged).toHaveBeenCalled());
    expect(calls.item_use_free_place).toHaveBeenCalledWith(WAITING_ROW.ref);
    expect(calls.item_detail).toHaveBeenCalledTimes(2);
    expect(await screen.findByText('NO PLACE TEXT')).toBeInTheDocument();
    expect(seen.some((d) => JSON.stringify(d).includes('Etsy is ready to use.'))).toBe(true);
  });

  it('no_free_place shows its message; with no place left the pane says so', async () => {
    bridge({
      item_detail: async () => WAITING_DETAIL(),
      item_use_free_place: async () => ({ ok: false, error: { code: 'no_free_place', message: 'ALL PLACES IN USE' } }),
    });
    const seen = [];
    window.addEventListener('lgk', (e) => { if (e.detail.name === 'toast') seen.push(e.detail.detail); });
    const { unmount } = render(DetailPane, { selected: WAITING_ROW.ref });
    await fireEvent.click(await screen.findByRole('button', { name: 'Use this item' }));
    await waitFor(() => expect(seen.some((d) => JSON.stringify(d).includes('ALL PLACES IN USE'))).toBe(true));
    unmount();
    bridge({ item_detail: async () => WAITING_DETAIL(false) });
    render(DetailPane, { selected: { ...WAITING_ROW.ref } });
    expect(await screen.findByText('NO PLACE TEXT')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Use this item' })).toBeNull();
  });
});

describe('import review: waiting rows', () => {
  it('uses the waiting header before a file is chosen', async () => {
    bridge({ licence_view: async () => ({ ok: true, usage: { used: 3, limit: 5 } }) });
    render(ImportSheet, { onclose: () => {} });
    expect(await screen.findByText(/so 2 more items can be ready to use/)).toHaveTextContent(/waits for Pro/);
  });

  it('rows that wait show the lock and their state and keep their picker; no limit warning', async () => {
    bridge({
      import_open: async () => ({ ok: true, handle: 'h', needs_password: false, mapping: null }),
      import_plan: async () => ({ ok: true, subtitle: 'sub', summary: 'SUMMARY · 1 will be ready to use; 1 will wait', diagnostics: [],
        conflicts: [], limited: 0, waiting: 1,
        rows: [{ row: 1, name: 'One', website: 'a', username: 'u', kind: 'Login', status: 'New', decision: 'add' },
          { row: 2, name: 'Two', website: 'b', username: 'u', kind: 'Login', status: 'New', decision: 'add', waiting: true, state: 'Waits for Pro' }] }),
    });
    render(ImportSheet, { onclose: () => {} });
    await fireEvent.click(await screen.findByRole('button', { name: 'Choose file…' }));
    expect(await screen.findByText('Waits for Pro')).toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: /Two/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Import' })).not.toBeDisabled();
    expect(screen.queryByText(/free plan leaves out/i)).toBeNull();
  });

  it('the switch report shows the waiting line with the upgrade action', () => {
    render(SwitchReport, { report: { toast: 'Done', kinds: [], passkeys: { imported: 0, skipped: 0 }, attachments: 0,
      fields: { kept: 0, split: 0, moved: 0, dropped: 0 }, duplicates: 0, not_carried: [], notes: [],
      waiting_line: '2 items arrived and wait for Pro.' }, ondone: () => {} });
    expect(screen.getByRole('note')).toHaveTextContent('2 items arrived and wait for Pro.');
    expect(screen.getByRole('button', { name: 'Buy Pro' })).toBeInTheDocument();
  });
});

describe('bulk bar', () => {
  it('offers no copy or fill action, so waiting items are never copied in bulk', () => {
    render(BulkBar, { count: 2, total: 2, onselectall: () => {}, ondeselectall: () => {}, ondone: () => {}, onaction: () => {} });
    const names = screen.getAllByRole('button').map((b) => b.textContent.trim());
    expect(names.some((n) => /copy|fill/i.test(n))).toBe(false);
    expect(names).toEqual(expect.arrayContaining(['Delete', 'Export']));
  });
});
