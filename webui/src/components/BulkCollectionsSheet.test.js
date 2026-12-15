import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { toast } from '../lib/toast.js';
import BulkCollectionsSheet from './BulkCollectionsSheet.svelte';

vi.mock('../lib/toast.js', async (importOriginal) => ({ ...(await importOriginal()), toast: vi.fn() }));

const REFS = [{ source: 'credential', id: 'a1', kind: 'web' }, { source: 'note', id: 'n1', kind: 'note' },
  { source: 'credential', id: 'd1', kind: 'desktop' }];
const VIEW = { ok: true, collection_ids: ['w1'], can_change: true, revision: 'r1',
  collections: [{ id: 'f1', label: 'Family', read_only: false, archived: false },
    { id: 's1', label: 'Shared', read_only: true, archived: false },
    { id: 'o1', label: 'Old', read_only: false, archived: true },
    { id: 'w1', label: 'Work', read_only: false, archived: false }] };

beforeEach(() => { toast.mockClear(); });
afterEach(() => { delete window.pywebview; });

function install(api) {
  window.pywebview = { api };
  return api;
}

async function chooseAndConfirm(label) {
  await fireEvent.click(await screen.findByLabelText(label));
  await fireEvent.click(screen.getByRole('button', { name: 'Move' }));
  const confirm = await screen.findByText(`Move 3 items to ${label}?`);
  const modal = confirm.closest('[role="dialog"], [role="alertdialog"]') ?? document.body;
  const buttons = within(modal).getAllByRole('button', { name: 'Move' });
  await fireEvent.click(buttons[buttons.length - 1]);
}

describe('bulk move to collection', () => {
  it('lists only writable, unarchived collections', async () => {
    install({ item_collections_get: vi.fn().mockResolvedValue(VIEW) });
    render(BulkCollectionsSheet, { refs: REFS, onclose: vi.fn() });
    expect(await screen.findByLabelText('Family')).toBeInTheDocument();
    expect(screen.getByLabelText('Work')).toBeInTheDocument();
    expect(screen.queryByLabelText('Shared')).toBeNull();
    expect(screen.queryByLabelText('Old')).toBeNull();
  });

  it('moves every selected item with one call after the confirmation', async () => {
    const api = install({
      item_collections_get: vi.fn().mockResolvedValue(VIEW),
      items_collections_move: vi.fn().mockResolvedValue({ ok: true, done: 3, results: [{ ok: true }, { ok: true }, { ok: true }] }),
    });
    const ondone = vi.fn();
    const onclose = vi.fn();
    render(BulkCollectionsSheet, { refs: REFS, onclose, ondone });
    await chooseAndConfirm('Family');
    await waitFor(() => expect(api.items_collections_move).toHaveBeenCalledTimes(1));
    expect(api.items_collections_move).toHaveBeenCalledWith(REFS, 'f1');
    expect(toast).toHaveBeenCalledWith('3 items moved to Family.');
    expect(toast).toHaveBeenCalledTimes(1);
    expect(ondone).toHaveBeenCalled();
    expect(onclose).toHaveBeenCalled();
  });

  it('reports the items that were not moved with the first reason', async () => {
    install({
      item_collections_get: vi.fn().mockResolvedValue(VIEW),
      items_collections_move: vi.fn().mockResolvedValue({ ok: true, done: 1,
        results: [{ ok: true }, { ok: false, error: 'Read-only shared item.' }, { ok: false, error: 'Item is gone.' }] }),
    });
    const onclose = vi.fn();
    render(BulkCollectionsSheet, { refs: REFS, onclose });
    await chooseAndConfirm('Work');
    await waitFor(() => expect(onclose).toHaveBeenCalled());
    expect(toast).toHaveBeenCalledWith('1 item moved to Work.');
    expect(toast).toHaveBeenCalledWith('2 items were not changed', 'Read-only shared item.', 'error');
  });

  it('keeps the sheet open and shows the error when the move is refused', async () => {
    install({
      item_collections_get: vi.fn().mockResolvedValue(VIEW),
      items_collections_move: vi.fn().mockResolvedValue({ ok: false, error: { code: 'locked', message: 'Locked.' } }),
    });
    const onclose = vi.fn();
    const ondone = vi.fn();
    render(BulkCollectionsSheet, { refs: REFS, onclose, ondone });
    await chooseAndConfirm('Family');
    await waitFor(() => expect(toast).toHaveBeenCalledWith('Locked.', '', 'error'));
    expect(onclose).not.toHaveBeenCalled();
    expect(ondone).not.toHaveBeenCalled();
  });

  it('closes with the error when the collections cannot be read', async () => {
    const api = install({
      item_collections_get: vi.fn().mockResolvedValue({ ok: false, error: { code: 'locked', message: 'Locked.' } }),
      items_collections_move: vi.fn(),
    });
    const onclose = vi.fn();
    render(BulkCollectionsSheet, { refs: REFS, onclose });
    await waitFor(() => expect(onclose).toHaveBeenCalled());
    expect(toast).toHaveBeenCalledWith('Locked.', '', 'error');
    expect(api.items_collections_move).not.toHaveBeenCalled();
  });
});
