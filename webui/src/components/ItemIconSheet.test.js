import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';

vi.mock('../lib/iconPicture.js', () => ({ iconFromFile: vi.fn() }));

import { iconFromFile } from '../lib/iconPicture.js';
import ItemIconSheet from './ItemIconSheet.svelte';
import ItemTile from './ItemTile.svelte';
import DetailPane from './DetailPane.svelte';
import { ALPHA, fakeApi } from '../test/fakeApi.js';

const REF = { source: 'credential', id: 'a1', kind: 'web' };

afterEach(() => { vi.clearAllMocks(); delete window.pywebview; });

function install(api) {
  window.pywebview = { api };
  return api;
}

function setup(choice = null, setResult = undefined) {
  const api = install({
    item_icon_get: vi.fn().mockResolvedValue({ ok: true, choice }),
    item_icon_set: vi.fn().mockImplementation(async (_ref, next) => setResult ?? { ok: true, choice: next }),
  });
  const onsaved = vi.fn();
  const onclose = vi.fn();
  render(ItemIconSheet, { selected: REF, kind: 'web', origin: 'https://example.test', onsaved, onclose });
  return { api, onsaved, onclose };
}

describe('ItemTile choice', () => {
  it('draws a picture first, then a chosen logo, then a chosen glyph, then the automatic icon', () => {
    const pic = render(ItemTile, { kind: 'web', origin: 'https://github.com', icon: 'data:image/png;base64,AA', choice: { type: 'logo', slug: 'netflix' } });
    expect(pic.container.querySelector('img')).not.toBeNull();
    pic.unmount();
    const logo = render(ItemTile, { kind: 'web', origin: 'https://github.com', choice: { type: 'logo', slug: 'netflix' } });
    expect(logo.container.querySelector('[data-logo]').dataset.logo).toBe('netflix');
    logo.unmount();
    const glyph = render(ItemTile, { kind: 'card', origin: 'https://github.com', choice: { type: 'glyph', name: 'wifi' } });
    expect(glyph.container.querySelector('[data-logo]')).toBeNull();
    expect(glyph.container.querySelector('.glyph').classList.contains('tint-success')).toBe(true);
    glyph.unmount();
    const unknown = render(ItemTile, { kind: 'web', origin: 'https://github.com', choice: { type: 'logo', slug: 'nope-x' } });
    expect(unknown.container.querySelector('[data-logo]').dataset.logo).toBe('github');
    unknown.unmount();
    const badGlyph = render(ItemTile, { kind: 'note', choice: { type: 'glyph', name: 'nope' } });
    expect(badGlyph.container.querySelector('[data-kind="note"]')).not.toBeNull();
  });
});

describe('item icon sheet', () => {
  it('loads the current choice and saves a picked logo', async () => {
    const { api, onsaved, onclose } = setup({ type: 'glyph', name: 'key' });
    expect(await screen.findByRole('dialog', { name: 'Icon' })).toBeInTheDocument();
    expect(await screen.findByRole('button', { name: 'Key' })).toHaveAttribute('aria-pressed', 'true');
    await fireEvent.input(screen.getByRole('searchbox', { name: 'Search logos' }), { target: { value: 'GITHUB' } });
    const logos = screen.getByRole('group', { name: 'Logos' });
    await fireEvent.click(within(logos).getByRole('button', { name: 'GitHub' }));
    expect(within(logos).getByRole('button', { name: 'GitHub' })).toHaveAttribute('aria-pressed', 'true');
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(api.item_icon_set).toHaveBeenCalledWith(REF, { type: 'logo', slug: 'github' }));
    expect(onsaved).toHaveBeenCalledWith({ ok: true, choice: { type: 'logo', slug: 'github' } });
    expect(onclose).toHaveBeenCalled();
  });

  it('says when no logo matches', async () => {
    setup();
    await fireEvent.input(await screen.findByRole('searchbox', { name: 'Search logos' }), { target: { value: 'zzzzqqq' } });
    expect(screen.getByText('No logo matches.')).toBeInTheDocument();
  });

  it('saves a glyph', async () => {
    const { api } = setup();
    await fireEvent.click(await screen.findByRole('button', { name: 'Wi-Fi' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(api.item_icon_set).toHaveBeenCalledWith(REF, { type: 'glyph', name: 'wifi' }));
  });

  it('goes back to the automatic icon', async () => {
    const { api } = setup({ type: 'logo', slug: 'github' });
    await fireEvent.click(await screen.findByRole('button', { name: 'Use automatic icon' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(api.item_icon_set).toHaveBeenCalledWith(REF, null));
  });

  it('closes without a call when nothing changed', async () => {
    const { api, onclose } = setup({ type: 'glyph', name: 'key' });
    await fireEvent.click(await screen.findByRole('button', { name: 'Save' }));
    expect(onclose).toHaveBeenCalled();
    expect(api.item_icon_set).not.toHaveBeenCalled();
  });

  it('saves a converted picture', async () => {
    iconFromFile.mockResolvedValue({ dataUrl: 'data:image/png;base64,QUJD', data: 'QUJD' });
    const { api } = setup();
    await screen.findByRole('button', { name: 'Choose picture…' });
    const input = screen.getByTestId('icon-file');
    const file = new File(['x'], 'a.png', { type: 'image/png' });
    await fireEvent.change(input, { target: { files: [file] } });
    await waitFor(() => expect(screen.getByTestId('icon-preview').querySelector('img')).not.toBeNull());
    expect(iconFromFile).toHaveBeenCalledWith(file);
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(api.item_icon_set).toHaveBeenCalledWith(REF, { type: 'image', data: 'QUJD' }));
  });

  it('explains a picture that cannot be used', async () => {
    iconFromFile.mockResolvedValue({ error: true });
    setup();
    await screen.findByRole('button', { name: 'Choose picture…' });
    await fireEvent.change(screen.getByTestId('icon-file'), { target: { files: [new File(['x'], 'a.gif', { type: 'image/gif' })] } });
    expect(await screen.findByRole('alert')).toHaveTextContent('That picture could not be used.');
  });

  it('shows the error and stays open when saving fails', async () => {
    const { onclose } = setup(null, { ok: false, error: { code: 'locked', message: 'Unlock first.' } });
    await fireEvent.click(await screen.findByRole('button', { name: 'Globe' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Unlock first.');
    expect(onclose).not.toHaveBeenCalled();
  });

  it('shows the picture limit message from the app and stays open', async () => {
    iconFromFile.mockResolvedValue({ dataUrl: 'data:image/png;base64,QUJD', data: 'QUJD' });
    const message = 'You can have up to 300 picture icons. Remove one, or choose a logo or symbol.';
    const { onclose, onsaved } = setup(null, { ok: false, error: { code: 'limit', message } });
    await screen.findByRole('button', { name: 'Choose picture…' });
    await fireEvent.change(screen.getByTestId('icon-file'), { target: { files: [new File(['x'], 'a.png', { type: 'image/png' })] } });
    await waitFor(() => expect(screen.getByTestId('icon-preview').querySelector('img')).not.toBeNull());
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(message);
    expect(onclose).not.toHaveBeenCalled();
    expect(onsaved).not.toHaveBeenCalled();
  });

  it('shows the picture note', async () => {
    setup();
    expect(await screen.findByText(/syncs to your other devices once they have this version/)).toBeInTheDocument();
  });
});

describe('DetailPane icon', () => {
  const detail = { ok: true, kind: 'web', title: 'Alpha', subtitle: '', username: 'ann', has_password: true,
    has_totp: false, strict: false, notes: '', tags: [], target: '', origin: null, favorite: false, actions: ['edit'] };

  it('opens the icon sheet from the header tile', async () => {
    const api = fakeApi({ item_detail: vi.fn().mockResolvedValue(detail) });
    const onchanged = vi.fn();
    render(DetailPane, { selected: ALPHA.ref, onchanged });
    await fireEvent.click(await screen.findByRole('button', { name: 'Change icon for Alpha' }));
    expect(await screen.findByRole('dialog', { name: 'Icon' })).toBeInTheDocument();
    await fireEvent.click(await screen.findByRole('button', { name: 'Bank' }));
    api.item_icon_set.mockResolvedValue({ ok: true, choice: { type: 'glyph', name: 'bank' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onchanged).toHaveBeenCalled());
    expect(screen.queryByRole('dialog', { name: 'Icon' })).toBeNull();
  });

  it('opens the icon sheet from the More menu', async () => {
    fakeApi({ item_detail: vi.fn().mockResolvedValue(detail) });
    render(DetailPane, { selected: ALPHA.ref });
    await fireEvent.click(await screen.findByRole('button', { name: 'More actions' }));
    await fireEvent.click(screen.getByRole('menuitem', { name: 'Change icon' }));
    expect(await screen.findByRole('dialog', { name: 'Icon' })).toBeInTheDocument();
  });
});
