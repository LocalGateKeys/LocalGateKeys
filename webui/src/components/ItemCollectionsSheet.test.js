import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import ItemCollectionsSheet from './ItemCollectionsSheet.svelte';

const REF = { source: 'credential', id: 'a1', kind: 'web' };
const VIEW = { ok: true, collection_ids: ['w1'], names: ['Work'], limit: 2, can_change: true, revision: 'r1',
  collections: [{ id: 'f1', label: 'Family', read_only: false, archived: false },
    { id: 's1', label: 'Shared', read_only: true, archived: false },
    { id: 'w1', label: 'Work', read_only: false, archived: false }] };

afterEach(() => { vi.restoreAllMocks(); delete window.pywebview; });

function install(api) {
  window.pywebview = { api };
  return api;
}

describe('item collections sheet', () => {
  it('saves the ticked collections with the revision', async () => {
    const api = install({
      item_collections_get: vi.fn().mockResolvedValue(VIEW),
      item_collections_set: vi.fn().mockResolvedValue({ ...VIEW, collection_ids: ['w1', 'f1'], names: ['Work', 'Family'] }),
    });
    const onsaved = vi.fn();
    const onclose = vi.fn();
    render(ItemCollectionsSheet, { selected: REF, onsaved, onclose });
    expect(await screen.findByLabelText('Work')).toBeInTheDocument();
    expect(screen.getByRole('dialog', { name: 'Collections' })).toBeInTheDocument();
    expect(screen.getByLabelText('Work').checked).toBe(true);
    expect(screen.getByLabelText(/Shared/).disabled).toBe(true); // read-only shared collection
    expect(screen.getByText('Collections shared with you read-only cannot be changed here.')).toBeInTheDocument();
    await fireEvent.click(screen.getByLabelText('Family'));
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(api.item_collections_set).toHaveBeenCalledWith(REF, ['w1', 'f1'], 'r1'));
    expect(onsaved).toHaveBeenCalled();
    expect(onclose).toHaveBeenCalled();
  });

  it('stops at the limit', async () => {
    install({ item_collections_get: vi.fn().mockResolvedValue({ ...VIEW, limit: 1 }) });
    render(ItemCollectionsSheet, { selected: REF, onclose: vi.fn() });
    await screen.findByLabelText('Family');
    expect(screen.getByLabelText('Family').disabled).toBe(true);
    expect(screen.getByLabelText('Work').disabled).toBe(false); // can still be unticked
    expect(screen.getByText('An item can be in up to 1 collections.')).toBeInTheDocument();
  });

  it('shows the error and stays open when saving fails', async () => {
    install({
      item_collections_get: vi.fn().mockResolvedValue(VIEW),
      item_collections_set: vi.fn().mockResolvedValue({ ok: false, error: { code: 'read_only', message: 'Nope.' } }),
    });
    const onclose = vi.fn();
    render(ItemCollectionsSheet, { selected: REF, onclose });
    await screen.findByLabelText('Family');
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Nope.');
    expect(onclose).not.toHaveBeenCalled();
  });

  it('points to Manage collections when there are none', async () => {
    install({ item_collections_get: vi.fn().mockResolvedValue({ ...VIEW, collection_ids: [], collections: [] }) });
    const onmanage = vi.fn();
    const onclose = vi.fn();
    render(ItemCollectionsSheet, { selected: REF, onclose, onmanage });
    expect(await screen.findByText('No collections yet. Create one in Manage collections.')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Manage collections' }));
    expect(onmanage).toHaveBeenCalled();
    expect(onclose).toHaveBeenCalled();
  });

  it('locks every box for a typed item in a read-only collection', async () => {
    install({ item_collections_get: vi.fn().mockResolvedValue({ ...VIEW, can_change: false }) });
    render(ItemCollectionsSheet, { selected: { source: 'typed', id: 'n1', kind: 'note' }, onclose: vi.fn() });
    await screen.findByLabelText('Family');
    expect(screen.getByLabelText('Family').disabled).toBe(true);
    expect(screen.getByRole('button', { name: 'Save' }).disabled).toBe(true);
  });
});
