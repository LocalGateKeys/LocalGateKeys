import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import Home from './Home.svelte';
import ExportSheet from '../components/ExportSheet.svelte';
import { ALPHA, NOTE, UNLOCKED, fakeApi } from '../test/fakeApi.js';

afterEach(() => { delete window.pywebview; });

const toasts = () => {
  const seen = [];
  window.addEventListener('lgk', (e) => { if (e.detail.name === 'toast') seen.push(e.detail.detail); });
  return seen;
};

describe('Select mode on the item list', () => {
  let api;
  const batch = (refs) => ({ ok: true, done: refs.length, results: refs.map((ref) => ({ id: ref.id, ok: true })) });
  beforeEach(() => {
    api = fakeApi({
      items_trash: vi.fn(async (refs) => ({ ...batch(refs), undo: { ids: refs.map((ref) => ref.id) } })),
      items_favorite: vi.fn(async (refs) => batch(refs)),
      items_collections_move: vi.fn(async (refs) => batch(refs)),
    });
  });

  async function enter() {
    render(Home, { vault: UNLOCKED });
    await screen.findByRole('option', { name: /Alpha/ });
    await fireEvent.click(screen.getByRole('button', { name: 'Select' }));
    return screen.getByRole('toolbar', { name: 'Actions for the selected items' });
  }

  it('ticks rows, selects and deselects all, and Escape leaves', async () => {
    const bar = await enter();
    expect(within(bar).getByText('0 selected')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('checkbox', { name: 'Select Alpha' }));
    expect(within(bar).getByText('1 selected')).toBeInTheDocument();
    await fireEvent.click(within(bar).getByRole('button', { name: 'Select all' }));
    expect(within(bar).getByText('2 selected')).toBeInTheDocument();
    await fireEvent.click(within(bar).getByRole('button', { name: 'Deselect all' }));
    expect(within(bar).getByText('0 selected')).toBeInTheDocument();
    await fireEvent.keyDown(document.body, { key: 'Escape' });
    await waitFor(() => expect(screen.queryByRole('toolbar', { name: 'Actions for the selected items' })).toBeNull());
    expect(screen.queryByRole('checkbox', { name: 'Select Alpha' })).toBeNull();
  });

  it('Ctrl-click enters select mode, Shift-click ticks a range, Ctrl+A ticks all', async () => {
    render(Home, { vault: UNLOCKED });
    const alpha = await screen.findByRole('option', { name: /Alpha/ });
    await fireEvent.click(alpha, { ctrlKey: true });
    const bar = screen.getByRole('toolbar', { name: 'Actions for the selected items' });
    expect(within(bar).getByText('1 selected')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('option', { name: /Router/ }), { shiftKey: true });
    expect(within(bar).getByText('2 selected')).toBeInTheDocument();
    await fireEvent.click(within(bar).getByRole('button', { name: 'Deselect all' }));
    await fireEvent.keyDown(screen.getByRole('listbox'), { key: 'a', ctrlKey: true });
    expect(within(bar).getByText('2 selected')).toBeInTheDocument();
    expect(api.item_detail).toBeDefined();
  });

  it('deletes with one bridge call (the bridge asks once) and offers Undo for every item', async () => {
    const seen = toasts();
    const bar = await enter();
    await fireEvent.click(within(bar).getByRole('button', { name: 'Select all' }));
    await fireEvent.click(within(bar).getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(api.items_trash).toHaveBeenCalledTimes(1));
    expect(api.items_trash).toHaveBeenCalledWith([ALPHA.ref, NOTE.ref]);
    expect(api.item_trash).not.toHaveBeenCalled();
    await waitFor(() => expect(seen.some((s) => s.title === '2 items moved to Recently deleted.')).toBe(true));
    const toast = seen.find((s) => s.title === '2 items moved to Recently deleted.');
    expect(toast.actions[0].label).toBe('Undo');
    await toast.actions[0].run();
    expect(api.trash_restore).toHaveBeenCalledWith(['a1', 'n1']);
  });

  it('a cancelled delete question shows nothing and a refused item is reported', async () => {
    const seen = toasts();
    api.items_trash.mockResolvedValueOnce({ ok: false, error: { code: 'cancelled', message: 'Cancelled.' } });
    const bar = await enter();
    await fireEvent.click(screen.getByRole('checkbox', { name: 'Select Alpha' }));
    await fireEvent.click(within(bar).getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(api.items_trash).toHaveBeenCalledTimes(1));
    expect(seen).toEqual([]);
    api.items_trash.mockResolvedValueOnce({ ok: true, done: 1, undo: { ids: ['a1'] }, results: [
      { id: 'a1', ok: true }, { id: 'n1', ok: false, code: 'read_only', error: 'Read-only.' }] });
    await fireEvent.click(within(bar).getByRole('button', { name: 'Select all' }));
    await fireEvent.click(within(bar).getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(seen.some((s) => s.title === '1 item was not changed' && s.message === 'Read-only.')).toBe(true));
    expect(seen.some((s) => s.title === '1 item moved to Recently deleted.')).toBe(true);
  });

  it('favorites only the items that are not favorites yet, and unfavorites the others', async () => {
    const bar = await enter();
    await fireEvent.click(within(bar).getByRole('button', { name: 'Select all' }));
    await fireEvent.click(within(bar).getByRole('button', { name: 'Favorite' }));
    let dialog = await screen.findByRole('dialog', { name: 'Add 1 item to Favorites?' });
    expect(api.items_favorite).not.toHaveBeenCalled();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Favorite' }));
    await waitFor(() => expect(api.items_favorite).toHaveBeenCalledTimes(1));
    expect(api.items_favorite).toHaveBeenCalledWith([ALPHA.ref], true);
    await fireEvent.click(within(bar).getByRole('button', { name: 'Unfavorite' }));
    dialog = await screen.findByRole('dialog', { name: 'Remove 1 item from Favorites?' });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Unfavorite' }));
    await waitFor(() => expect(api.items_favorite).toHaveBeenCalledWith([NOTE.ref], false));
    expect(api.item_favorite).not.toHaveBeenCalled();
  });

  it('cancelling the favorite question changes nothing', async () => {
    const bar = await enter();
    await fireEvent.click(within(bar).getByRole('button', { name: 'Select all' }));
    await fireEvent.click(within(bar).getByRole('button', { name: 'Favorite' }));
    const dialog = await screen.findByRole('dialog', { name: 'Add 1 item to Favorites?' });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(api.items_favorite).not.toHaveBeenCalled();
  });

  function collections() {
    api.item_collections_get.mockResolvedValue({ ok: true, collection_ids: ['w1', 's1'], names: [], limit: 20,
      can_change: true, revision: 'r1', collections: [{ id: 'f1', label: 'Family', read_only: false, archived: false },
        { id: 's1', label: 'Shared', read_only: true, archived: false }, { id: 'w1', label: 'Work', read_only: false, archived: false }] });
  }

  it('moves the selected items to one collection with one bridge call after confirming', async () => {
    collections();
    const bar = await enter();
    await fireEvent.click(within(bar).getByRole('button', { name: 'Select all' }));
    await fireEvent.click(within(bar).getByRole('button', { name: 'Move to collection' }));
    const dialog = await screen.findByRole('dialog', { name: 'Move to collection' });
    expect(within(dialog).queryByLabelText('Shared')).toBeNull();
    await fireEvent.click(within(dialog).getByLabelText('Family'));
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Move' }));
    const ask = await screen.findByRole('dialog', { name: 'Move 2 items to Family?' });
    expect(api.items_collections_move).not.toHaveBeenCalled();
    await fireEvent.click(within(ask).getByRole('button', { name: 'Move' }));
    await waitFor(() => expect(api.items_collections_move).toHaveBeenCalledTimes(1));
    expect(api.items_collections_move).toHaveBeenCalledWith([ALPHA.ref, NOTE.ref], 'f1');
    expect(api.item_collections_set).not.toHaveBeenCalled();
  });

  it('cancelling the move question moves nothing and keeps the sheet open', async () => {
    collections();
    const bar = await enter();
    await fireEvent.click(within(bar).getByRole('button', { name: 'Select all' }));
    await fireEvent.click(within(bar).getByRole('button', { name: 'Move to collection' }));
    const sheet = await screen.findByRole('dialog', { name: 'Move to collection' });
    await fireEvent.click(within(sheet).getByLabelText('Work'));
    await fireEvent.click(within(sheet).getByRole('button', { name: 'Move' }));
    const ask = await screen.findByRole('dialog', { name: 'Move 2 items to Work?' });
    await fireEvent.click(within(ask).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Move 2 items to Work?' })).toBeNull());
    expect(screen.getByRole('dialog', { name: 'Move to collection' })).toBeInTheDocument();
    expect(api.items_collections_move).not.toHaveBeenCalled();
  });

  it('cancelling the export question opens no export sheet', async () => {
    const bar = await enter();
    await fireEvent.click(screen.getByRole('checkbox', { name: 'Select Alpha' }));
    await fireEvent.click(within(bar).getByRole('button', { name: 'Export' }));
    const ask = await screen.findByRole('dialog', { name: 'Export 1 selected item?' });
    await fireEvent.click(within(ask).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(screen.queryByText('Exports only the 1 item you selected.')).toBeNull();
  });

  it('Export opens the export sheet for the selected items only', async () => {
    api.export_formats = vi.fn().mockResolvedValue({ ok: true, intro: 'Writes a copy.', min_password: 12, warnings: [],
      formats: [{ key: 'kdbx', label: 'KeePass' }, { key: 'cxf', label: 'CXF' }] });
    api.export_coverage = vi.fn().mockResolvedValue({ ok: true, lines: [] });
    api.export_items = vi.fn().mockResolvedValue({ ok: true, items: [{ id: 'a1', title: 'Alpha', kind: 'Login' },
      { id: 'n1', title: 'Router', kind: 'Note' }, { id: 'z9', title: 'Other', kind: 'Login' }] });
    const bar = await enter();
    await fireEvent.click(screen.getByRole('checkbox', { name: 'Select Alpha' }));
    await fireEvent.click(within(bar).getByRole('button', { name: 'Export' }));
    const ask = await screen.findByRole('dialog', { name: 'Export 1 selected item?' });
    await fireEvent.click(within(ask).getByRole('button', { name: 'Export' }));
    expect(await screen.findByText('Exports only the 1 item you selected.')).toBeInTheDocument();
  });
});

describe('ExportSheet with selected ids', () => {
  it('offers only CXF, lists only the selected items and exports them', async () => {
    const api = fakeApi({
      export_formats: vi.fn().mockResolvedValue({ ok: true, intro: 'Writes a copy.', min_password: 12, warnings: [],
        formats: [{ key: 'kdbx', label: 'KeePass' }, { key: 'cxf', label: 'CXF' }] }),
      export_coverage: vi.fn().mockResolvedValue({ ok: true, lines: [] }),
      export_items: vi.fn().mockResolvedValue({ ok: true, items: [{ id: 'a1', title: 'Alpha', kind: 'Login' },
        { id: 'z9', title: 'Other', kind: 'Login' }] }),
      export_run: vi.fn().mockResolvedValue({ ok: true, title: 'Export complete', message: 'done' }),
    });
    render(ExportSheet, { ids: ['a1', 'c1'], onclose: vi.fn() });
    const format = await screen.findByRole('combobox', { name: 'Format' });
    expect(within(format).getAllByRole('option').map((o) => o.value)).toEqual(['cxf']);
    expect(await screen.findByText(/1 selected item cannot be written/)).toBeInTheDocument();
    expect(screen.queryByText('Other')).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'Export' }));
    await waitFor(() => expect(api.export_run).toHaveBeenCalledWith('cxf', false, '', '', ['a1']));
  });
});
