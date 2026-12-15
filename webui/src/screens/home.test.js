import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import Home from './Home.svelte';
import CodesCard from '../components/CodesCard.svelte';
import DetailPane from '../components/DetailPane.svelte';
import LoginEditor from '../components/LoginEditor.svelte';
import Generator from '../components/Generator.svelte';
import Palette from '../components/Palette.svelte';
import NewItem from '../components/NewItem.svelte';
import Overview from '../components/Overview.svelte';
import Label from '../test/Label.svelte';
import { ALPHA, NOTE, UNLOCKED, emit, fakeApi } from '../test/fakeApi.js';

afterEach(() => { delete window.pywebview; vi.useRealTimers(); });

describe('Home list and sidebar', () => {
  let api;
  beforeEach(() => { api = fakeApi(); });

  it('renders rows and filters by a sidebar entry', async () => {
    render(Home, { vault: UNLOCKED });
    expect(await screen.findByRole('option', { name: /Alpha/ })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: /Router/ })).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: /Favorites/ }));
    await waitFor(() => expect(api.items_list).toHaveBeenLastCalledWith('favorite', null, ''));
  });

  it('closes the password generator when another sidebar entry is clicked', async () => {
    const nav = await api.nav_get();
    nav.groups[2].entries.push({ label: 'Password generator', icon: 'nav.generator', token: null, count: null, action: 'password_generator_clicked' });
    api.nav_get.mockResolvedValue(nav);
    render(Home, { vault: UNLOCKED });
    await screen.findByRole('option', { name: /Alpha/ });
    const open = async () => {
      await fireEvent.click(await screen.findByRole('button', { name: /Password generator/ }));
      expect(await screen.findByRole('dialog', { name: /generator/i })).toBeInTheDocument();
    };
    await open();
    await fireEvent.click(screen.getByRole('button', { name: /Trash/ }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: /generator/i })).toBeNull());
    await open();
    await fireEvent.click(screen.getByRole('button', { name: /Favorites/ }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: /generator/i })).toBeNull());
    await open();
    await fireEvent.click(screen.getByRole('button', { name: /Settings/ }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: /generator/i })).toBeNull());
  });

  it('shows chips only when their count is above zero', async () => {
    render(Home, { vault: UNLOCKED });
    expect(await screen.findByRole('button', { name: 'Needs attention · 1' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Expiring/ })).not.toBeInTheDocument();
  });

  it('searches after typing', async () => {
    render(Home, { vault: UNLOCKED });
    await screen.findByRole('option', { name: /Alpha/ });
    await fireEvent.input(screen.getByRole('searchbox'), { target: { value: 'alp' } });
    await waitFor(() => expect(api.items_list).toHaveBeenLastCalledWith(null, null, 'alp'));
  });

  it('shows the empty state and its action clears filters', async () => {
    api.items_list.mockResolvedValue({ ok: true, items: [], count: 0, chips: { attention: 0, no2fa: 0, expiring: 0 },
      context: { title: 'All items', text: '' }, empty: { title: 'No matching items', text: 'Try another name, username or tag, or clear your filters.', action: 'Clear filters', action_id: 'clear_filters' } });
    render(Home, { vault: UNLOCKED });
    expect(await screen.findByText('No matching items')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    await waitFor(() => expect(api.items_list).toHaveBeenLastCalledWith(null, null, ''));
  });

  it('acts on the empty state action id, whatever language its text is in', async () => {
    api.items_list.mockResolvedValue({ ok: true, items: [], count: 0, chips: { attention: 0, no2fa: 0, expiring: 0 },
      context: { title: 'All items', text: '' }, empty: { title: 'Keine Treffer', text: '', action: 'Filter löschen', action_id: 'clear_filters' } });
    render(Home, { vault: UNLOCKED });
    await fireEvent.click(await screen.findByRole('button', { name: 'Filter löschen' }));
    await waitFor(() => expect(api.items_list).toHaveBeenLastCalledWith(null, null, ''));
  });

  it('shows the import card on an empty vault; Import opens the import page, Not now hides it', async () => {
    const empty = { ok: true, items: [], count: 0, chips: { attention: 0, no2fa: 0, expiring: 0 },
      context: { title: 'All items', text: '' }, empty: { title: 'No items yet', text: '', action: 'New item', action_id: 'new_item' } };
    api.items_list.mockResolvedValue({ ...empty, import_card: true });
    render(Home, { vault: UNLOCKED });
    const card = await screen.findByRole('region', { name: 'Import your passwords' });
    expect(within(card).getByText('Bring your logins over from another password manager or browser.')).toBeInTheDocument();
    await fireEvent.click(within(card).getByRole('button', { name: 'Not now' }));
    await waitFor(() => expect(api.import_card_dismiss).toHaveBeenCalled());
    api.items_list.mockResolvedValue({ ...empty, import_card: false });
    emit('items.changed', {});
    await waitFor(() => expect(screen.queryByRole('region', { name: 'Import your passwords' })).not.toBeInTheDocument());
  });

  it('the import card button opens the import page', async () => {
    api.items_list.mockResolvedValue({ ok: true, items: [], count: 0, chips: { attention: 0, no2fa: 0, expiring: 0 },
      context: { title: 'All items', text: '' }, empty: null, import_card: true });
    render(Home, { vault: UNLOCKED });
    const card = await screen.findByRole('region', { name: 'Import your passwords' });
    await fireEvent.click(within(card).getByRole('button', { name: 'Import' }));
    expect(await screen.findByText('Import passwords and items')).toBeInTheDocument();
  });

  it('hides the import card when the list has items', async () => {
    render(Home, { vault: UNLOCKED });
    await screen.findByRole('option', { name: /Alpha/ });
    expect(screen.queryByRole('region', { name: 'Import your passwords' })).not.toBeInTheDocument();
  });

  it('moves the selection with the keyboard and loads the detail', async () => {
    render(Home, { vault: UNLOCKED });
    const list = await screen.findByRole('listbox');
    await screen.findByRole('option', { name: /Alpha/ });
    await fireEvent.keyDown(list, { key: 'ArrowDown' });
    await waitFor(() => expect(api.item_detail).toHaveBeenLastCalledWith(ALPHA.ref));
    await fireEvent.keyDown(list, { key: 'ArrowDown' });
    await waitFor(() => expect(api.typed_detail).toHaveBeenLastCalledWith(NOTE.ref));
  });

  it('updates the status line on autolock ticks', async () => {
    render(Home, { vault: UNLOCKED });
    await screen.findByRole('option', { name: /Alpha/ });
    api.status_get.mockResolvedValue({ ok: true, autolock: 'Auto-lock in 1:00', clipboard: 'Clipboard clears in 9s', encrypted: 'Local · Encrypted', hint: '' });
    emit('autolock.tick', { remaining: 60 });
    expect(await screen.findByText('Auto-lock in 1:00')).toBeInTheDocument();
    expect(screen.getByText('Clipboard clears in 9s')).toBeInTheDocument();
  });

  it('fetches the sidebar and status line again when the language changes', async () => {
    render(Home, { vault: UNLOCKED });
    await screen.findByRole('option', { name: /Alpha/ });
    const nav = await api.nav_get();
    nav.groups[0].entries[0] = { ...nav.groups[0].entries[0], label: 'Alle Einträge' };
    api.nav_get.mockResolvedValue(nav);
    api.status_get.mockResolvedValue({ ok: true, autolock: 'Automatische Sperre in 1:00', clipboard: '', encrypted: 'Lokal · Verschlüsselt', hint: '' });
    emit('language_changed', { lang: 'de' });
    expect(await screen.findByRole('button', { name: /Alle Einträge/ })).toBeInTheDocument();
    expect(await screen.findByText('Automatische Sperre in 1:00')).toBeInTheDocument();
  });

  it('changes the sort and hides it while searching', async () => {
    render(Home, { vault: UNLOCKED });
    await screen.findByRole('option', { name: /Alpha/ });
    await fireEvent.change(screen.getByRole('combobox', { name: 'Sort by' }), { target: { value: 'title_desc' } });
    await waitFor(() => expect(api.items_sort_set).toHaveBeenLastCalledWith('title_desc', true));
    await fireEvent.click(screen.getByRole('checkbox', { name: 'Favorites first' }));
    await waitFor(() => expect(api.items_sort_set).toHaveBeenLastCalledWith('title_asc', false));
    await fireEvent.input(screen.getByRole('searchbox'), { target: { value: 'alp' } });
    expect(await screen.findByText('Best matches first')).toBeInTheDocument();
    expect(screen.queryByRole('combobox', { name: 'Sort by' })).not.toBeInTheDocument();
  });

  it('shows the sort choices with the current one selected, even when no options are sent', async () => {
    api.items_list.mockResolvedValue({ ok: true, items: [ALPHA], count: 1, chips: { attention: 0, no2fa: 0, expiring: 0 },
      context: { title: 'All items', text: '' }, empty: null,
      sort: { option: 'modified_desc', favorites_first: true, options: [] } });
    render(Home, { vault: UNLOCKED });
    const select = await screen.findByRole('combobox', { name: 'Sort by' });
    await waitFor(() => expect(within(select).getAllByRole('option')).toHaveLength(4));
    expect(select.value).toBe('modified_desc');
    expect(within(select).getByRole('option', { name: 'Date modified' }).selected).toBe(true);
  });

  it('reloads the list on items.changed', async () => {
    render(Home, { vault: UNLOCKED });
    await screen.findByRole('option', { name: /Alpha/ });
    const calls = api.items_list.mock.calls.length;
    emit('items.changed', {});
    await waitFor(() => expect(api.items_list.mock.calls.length).toBeGreaterThan(calls));
  });
});

describe('DetailPane', () => {
  it('reveals then masks again after mask_after', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const api = fakeApi({ item_reveal: vi.fn().mockResolvedValue({ ok: true, password: 'pw-alpha-1234567', mask_after: 2 }) });
    render(DetailPane, { selected: ALPHA.ref });
    await fireEvent.click(await screen.findByRole('button', { name: 'Show' }));
    expect(await screen.findByText('pw-alpha-1234567')).toBeInTheDocument();
    expect(api.item_reveal).toHaveBeenCalledWith(ALPHA.ref);
    vi.advanceTimersByTime(2100);
    await waitFor(() => expect(screen.queryByText('pw-alpha-1234567')).not.toBeInTheDocument());
  });

  it('drops a revealed password when the vault locks', async () => {
    fakeApi();
    render(DetailPane, { selected: ALPHA.ref });
    await fireEvent.click(await screen.findByRole('button', { name: 'Show' }));
    await screen.findByText('pw-alpha-1234567');
    emit('vault.state', { state: 'locked' });
    await waitFor(() => expect(screen.queryByText('pw-alpha-1234567')).not.toBeInTheDocument());
  });

  it('copies through the bridge and shows the live 2FA code', async () => {
    const api = fakeApi();
    render(DetailPane, { selected: ALPHA.ref });
    expect(await screen.findByText('123 456')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Copy password' }));
    expect(api.item_copy).toHaveBeenCalledWith(ALPHA.ref, 'password');
  });

  it('typed items show their safe fields', async () => {
    fakeApi({ typed_detail: vi.fn().mockResolvedValue({ ok: true, kind: 'card', title: 'Visa', subtitle: 'Payment card',
      fields: [{ name: 'brand', label: 'Card', value: 'Visa ending 6411', protected: false, present: true }], tags: [], favorite: false }) });
    render(DetailPane, { selected: { source: 'typed', id: 'c1', kind: 'card' } });
    expect(await screen.findByText('Visa ending 6411')).toBeInTheDocument();
  });

  it('a secure note stays masked until revealed', async () => {
    const api = fakeApi({ typed_detail: vi.fn().mockResolvedValue({ ok: true, kind: 'note', title: 'Router', subtitle: 'Secure note',
      fields: [{ name: 'body', label: 'Note body', value: null, protected: true, present: true }], tags: [], favorite: false }),
      typed_reveal: vi.fn().mockResolvedValue({ ok: true, value: 'line one' + String.fromCharCode(10) + 'line two', mask_after: 30 }),
      notes_formatting_get: vi.fn().mockResolvedValue({ ok: true, enabled: false }) });
    const selected = { source: 'typed', id: 'n1', kind: 'note' };
    render(DetailPane, { selected });
    expect(await screen.findByText('••••••••••••')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Reveal body' }));
    await waitFor(() => expect(api.typed_reveal).toHaveBeenCalledWith(selected, 'body'));
    expect(await screen.findByText(/line one/)).toHaveClass('notes');
  });

  it('strict logins hide the code until asked', async () => {
    fakeApi({ item_detail: vi.fn().mockResolvedValue({ ok: true, kind: 'web', title: 'Bank', subtitle: '', username: 'b',
      has_password: true, has_totp: true, strict: true, notes: null, tags: [], target: '', origin: null, favorite: false, actions: ['edit'] }) });
    render(DetailPane, { selected: ALPHA.ref });
    expect(await screen.findByText('Hidden · click to show')).toBeInTheDocument();
  });
});

describe('Wi-Fi QR', () => {
  const wifi = (security) => ({ ok: true, kind: 'wifi', title: 'Home', subtitle: 'Wi-Fi network', tags: [], favorite: false,
    fields: [{ name: 'security', label: 'Security', value: security, protected: false, present: true }] });
  const selected = { source: 'typed', id: 'w1', kind: 'wifi' };

  it('shows the QR in a dialog with the hint and drops it on close', async () => {
    const api = fakeApi({ typed_detail: vi.fn().mockResolvedValue(wifi('wpa2')),
      typed_wifi_qr: vi.fn().mockResolvedValue({ ok: true, png_data_url: 'data:image/png;base64,AAAA', ssid: 'HomeNet' }) });
    render(DetailPane, { selected });
    await fireEvent.click(await screen.findByRole('button', { name: 'Show QR' }));
    await waitFor(() => expect(api.typed_wifi_qr).toHaveBeenCalledWith(selected));
    expect(await screen.findByRole('dialog', { name: 'HomeNet' })).toBeInTheDocument();
    expect(screen.getByText(/image contains the Wi-Fi password/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Close' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(document.querySelector('img[src^="data:image/png"]')).toBeNull();
  });

  it('enterprise networks get a note instead of the button', async () => {
    fakeApi({ typed_detail: vi.fn().mockResolvedValue(wifi('wpa2-enterprise')) });
    render(DetailPane, { selected });
    expect(await screen.findByText(/Enterprise networks can't be shared/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Show QR' })).toBeNull();
  });
});

describe('JWT token on API-key items', () => {
  const selected = { source: 'typed', id: 'k1', kind: 'api_key' };
  const detail = { ok: true, kind: 'api_key', title: 'API', subtitle: 'API key', tags: [], favorite: false, revision: 2,
    fields: [{ name: 'key', label: 'Key', value: null, protected: true, present: true }] };
  const token = { alg: 'HS256', typ: 'JWT', iss: 'https://idp.example', sub: 'svc', aud: ['a'], iat: '2023-11-14 22:13',
    nbf: '', exp: '2027-01-15 08:00', expired: true, set_expiry_date: '2027-01-15' };

  it('shows the decoded token only after reveal and hides it again', async () => {
    fakeApi({ typed_detail: vi.fn().mockResolvedValue(detail),
      typed_reveal: vi.fn().mockResolvedValue({ ok: true, value: 'a.b.c', mask_after: 30, token }) });
    render(DetailPane, { selected });
    await screen.findByText('Key');
    expect(screen.queryByText('Signature not checked')).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: "Reveal key" }));
    expect(await screen.findByText('Signature not checked')).toBeInTheDocument();
    expect(screen.getByText('HS256 · JWT')).toBeInTheDocument();
    expect(screen.getByText('Expired')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: "Hide key" }));
    expect(screen.queryByText('Signature not checked')).toBeNull();
  });

  it('Set expiry from token saves the date through typed_save', async () => {
    const api = fakeApi({ typed_detail: vi.fn().mockResolvedValue(detail),
      typed_open: vi.fn().mockResolvedValue({ ok: true, kind: 'api_key', title: 'API', tags: ['x'], favorite: false,
        collection_ids: [], revision: 2, values: { service: 'svc' }, protected_present: { key: true } }),
      typed_reveal: vi.fn().mockResolvedValue({ ok: true, value: 'a.b.c', mask_after: 30, token }) });
    render(DetailPane, { selected });
    await fireEvent.click(await screen.findByRole('button', { name: "Reveal key" }));
    await fireEvent.click(await screen.findByRole('button', { name: 'Set expiry from token' }));
    await waitFor(() => expect(api.typed_save).toHaveBeenCalledWith(selected, 'api_key', {
      title: 'API', tags: ['x'], favorite: false, values: { service: 'svc', expires: '2027-01-15' },
      protected: {}, clear: [], revision: 2 }));
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Set expiry from token' })).toBeNull());
  });
});

describe('LoginEditor', () => {
  it('sends field changes and saves', async () => {
    const api = fakeApi();
    const onclose = vi.fn();
    render(LoginEditor, { ref: null, onclose });
    const url = await screen.findByLabelText('Website');
    await fireEvent.input(url, { target: { value: 'alpha.test' } });
    await fireEvent.input(screen.getByLabelText('Username'), { target: { value: 'ann' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(api.login_save).toHaveBeenCalledWith('d1'));
    expect(api.login_update).toHaveBeenCalled();
    await waitFor(() => expect(onclose).toHaveBeenCalledWith({ source: 'credential', id: 'a2', kind: 'web' }));
  });

  it('sends login_update calls one at a time and only the newest reply replaces the view', async () => {
    const resolvers = [];
    const view = (username) => ({ ok: true, draft_id: 'd1', kind: 'web', is_new: true, label: '', label_hint: 'x',
      urls: [{ url: '', match: 'exact_origin' }], username, password_set: true, favorite: false, tags: [], notes: '',
      totp_configured: false, policy: {}, errors: [], strength: null, dirty: true });
    const api = fakeApi({ login_update: vi.fn((id, changes) => new Promise((resolve) => resolvers.push(() => resolve(view(changes.username))))) });
    render(LoginEditor, { ref: null, onclose: vi.fn() });
    const user = await screen.findByLabelText('Username');
    await fireEvent.input(user, { target: { value: 'an' } });
    await fireEvent.input(user, { target: { value: 'ann' } });
    await new Promise((r) => setTimeout(r, 20));
    expect(api.login_update).toHaveBeenCalledTimes(1); // the second waits for the first, so it can never land first
    resolvers[0]();
    await waitFor(() => expect(api.login_update).toHaveBeenCalledTimes(2));
    expect(user).toHaveValue('ann');
    resolvers[1]();
    await new Promise((r) => setTimeout(r, 20));
    expect(user).toHaveValue('ann');
  });

  it('save waits for a pending login_update, so the last typed characters are saved', async () => {
    let finish;
    const order = [];
    const api = fakeApi({
      login_update: vi.fn((id, changes) => new Promise((resolve) => { finish = () => { order.push('update'); resolve({ ok: true, draft_id: id,
        kind: 'web', is_new: true, label: '', label_hint: 'x', urls: [{ url: '', match: 'exact_origin' }], username: changes.username,
        password_set: true, favorite: false, tags: [], notes: '', totp_configured: false, policy: {}, errors: [], strength: null, dirty: true }); }; })),
      login_save: vi.fn(async () => { order.push('save'); return { ok: true, ref: { source: 'credential', id: 'a2', kind: 'web' } }; }),
    });
    render(LoginEditor, { ref: null, onclose: vi.fn() });
    await fireEvent.input(await screen.findByLabelText('Username'), { target: { value: 'ann' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await new Promise((r) => setTimeout(r, 20));
    expect(api.login_save).not.toHaveBeenCalled();
    finish();
    await waitFor(() => expect(api.login_save).toHaveBeenCalledWith('d1'));
    expect(order).toEqual(['update', 'save']);
  });

  it('shows field errors from an invalid save', async () => {
    fakeApi({ login_save: vi.fn().mockResolvedValue({ ok: false, error: { code: 'invalid', message: 'Check the highlighted fields' },
      view: { draft_id: 'd1', kind: 'web', is_new: true, label: '', label_hint: 'Untitled login', urls: [{ url: '', match: 'exact_origin' }],
        username: '', password_set: true, favorite: false, tags: [], notes: '', totp_configured: false, policy: {},
        errors: [{ field: 'urls[0]', message: 'Enter a website address' }], strength: null, dirty: true } }) });
    render(LoginEditor, { ref: null, onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Enter a website address')).toBeInTheDocument();
  });

  it('edits a desktop login: no website row, the app path, and a way to the app binding', async () => {
    const ref = { source: 'credential', id: 'd9', kind: 'desktop' };
    const api = fakeApi({ login_open: vi.fn().mockResolvedValue({ ok: true, draft_id: 'd1', kind: 'desktop', is_new: false,
      label: 'DeCaveDev', label_hint: 'DeCaveDev', urls: [], app_path: String.raw`C:\Apps\DeCave.exe`, username: 'ann',
      password_set: false, favorite: false, tags: [], notes: '', totp_configured: false, policy: {}, errors: [],
      strength: null, dirty: false }) });
    const onbinding = vi.fn();
    render(LoginEditor, { ref, onclose: vi.fn(), onbinding });
    expect(await screen.findByRole('heading', { name: 'Edit desktop login' })).toBeInTheDocument();
    expect(api.login_open).toHaveBeenCalledWith(ref);
    expect(screen.queryByLabelText('Website')).toBeNull();
    expect(screen.getByLabelText('Username')).toHaveValue('ann');
    expect(screen.getByText(String.raw`C:\Apps\DeCave.exe`)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'App binding…' }));
    await waitFor(() => expect(onbinding).toHaveBeenCalledWith('d9'));
    expect(api.login_close).toHaveBeenCalledWith('d1');
  });
});

describe('Generator, palette and new item', () => {
  it('generates and copies', async () => {
    const api = fakeApi();
    render(Generator, { onclose: vi.fn() });
    expect(await screen.findByText('k7#Rv-pQ2m!Xe9wAbCd')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Copy' }));
    expect(api.generator_copy).toHaveBeenCalledWith('k7#Rv-pQ2m!Xe9wAbCd');
  });

  it('palette runs a command with Enter', async () => {
    const api = fakeApi();
    const onclose = vi.fn();
    render(Palette, { onclose, onopen: vi.fn(), onnavigate: vi.fn() });
    const input = screen.getByRole('combobox');
    await fireEvent.input(input, { target: { value: 'lock' } });
    await screen.findByRole('option', { name: /Lock now/ });
    await fireEvent.keyDown(input, { key: 'Enter' });
    await waitFor(() => expect(api.palette_run).toHaveBeenCalledWith('lock-now'));
  });

  it('palette names the open vault', async () => {
    const api = fakeApi();
    api.palette_query.mockResolvedValue({ ok: true, rows: [], vault: 'Work' });
    render(Palette, { onclose: vi.fn(), onopen: vi.fn(), onnavigate: vi.fn() });
    expect(await screen.findByText('Vault: Work')).toBeInTheDocument();
  });

  it('change password: the new password is copied only after the click', async () => {
    const api = fakeApi();
    const view = { ok: true, draft_id: 'd1', kind: 'web', is_new: false, label: 'Alpha', label_hint: '', urls: [{ url: 'https://alpha.test', match: 'exact_origin' }],
      username: 'ann', password_set: false, favorite: false, tags: [], notes: '', totp_configured: false, policy: {}, errors: [], strength: null, dirty: false };
    api.login_open.mockResolvedValue(view);
    api.login_regenerate.mockResolvedValue({ ...view, password_set: true, dirty: true });

    render(LoginEditor, { ref: ALPHA.ref, newPassword: true, onclose: vi.fn() });
    const copy = await screen.findByRole('button', { name: 'Copy new password' });
    expect(api.login_copy_password).not.toHaveBeenCalled();
    await fireEvent.click(copy);
    await waitFor(() => expect(api.login_copy_password).toHaveBeenCalledWith('d1'));
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Copy new password' })).not.toBeInTheDocument());
  });

  it('new item: website login opens the editor; other kinds say later', async () => {
    const onchoose = vi.fn();
    render(NewItem, { onchoose, onclose: vi.fn() });
    await fireEvent.click(screen.getByRole('button', { name: /Website login/ }));
    expect(onchoose).toHaveBeenCalledWith('web');
  });
});

describe('Generator answer tab', () => {
  it('switches to Answer and steps the word count between 2 and 6', async () => {
    const api = fakeApi({ generator_get: vi.fn().mockResolvedValue({ ok: true, options: { mode: 'password', answer_words: 2 } }),
      generator_generate: vi.fn().mockImplementation(async (o) => ({ ok: true, value: 'correct horse', health: 'h', options: { ...o } })) });
    render(Generator, { onclose: () => {} });
    await fireEvent.click(await screen.findByRole('button', { name: 'Answer' }));
    await waitFor(() => expect(api.generator_generate).toHaveBeenLastCalledWith(expect.objectContaining({ mode: 'answer' })));
    expect(await screen.findByRole('button', { name: 'Fewer words' })).toBeDisabled();
    await fireEvent.click(screen.getByRole('button', { name: 'More words' }));
    await waitFor(() => expect(api.generator_generate).toHaveBeenLastCalledWith(expect.objectContaining({ answer_words: 3 })));
  });
});

describe('Old build reminder', () => {
  it('asks after unlock; Not now snoozes and Check now runs the check', async () => {
    const reminder = { ok: true, due: true, title: 'Check for updates?', text: 'This version of LocalGateKeys is 200 days old.' };
    let api = fakeApi({ updates_reminder: vi.fn().mockResolvedValue(reminder), updates_snooze: vi.fn().mockResolvedValue({ ok: true }),
      updates_check: vi.fn().mockResolvedValue({ ok: true, available: false, message: 'Up to date.' }) });
    const first = render(Home, { vault: UNLOCKED });
    await fireEvent.click(await screen.findByRole('button', { name: 'Not now' }));
    expect(api.updates_snooze).toHaveBeenCalled();
    expect(api.updates_check).not.toHaveBeenCalled();
    first.unmount();
    render(Home, { vault: UNLOCKED });
    await fireEvent.click(await screen.findByRole('button', { name: 'Check now' }));
    await waitFor(() => expect(api.updates_check).toHaveBeenCalled());
  });
});

describe('Rating prompt', () => {
  it('asks once the update reminder is quiet and sends the answer', async () => {
    const api = fakeApi({ updates_reminder: vi.fn().mockResolvedValue({ ok: true, due: false }),
      rating_prompt: vi.fn().mockResolvedValue({ ok: true, due: true, title: 'Enjoying LocalGateKeys?', text: 'Rate it now?' }),
      rating_answer: vi.fn().mockResolvedValue({ ok: true }) });
    render(Home, { vault: UNLOCKED });
    await fireEvent.click(await screen.findByRole('button', { name: 'Rate now' }));
    await waitFor(() => expect(api.rating_answer).toHaveBeenCalledWith(true));
  });

  it('stays quiet while the update reminder is showing', async () => {
    const api = fakeApi({ updates_reminder: vi.fn().mockResolvedValue({ ok: true, due: true, title: 'Check for updates?', text: 'Old.' }),
      rating_prompt: vi.fn() });
    render(Home, { vault: UNLOCKED });
    await screen.findByRole('button', { name: 'Check now' });
    expect(api.rating_prompt).not.toHaveBeenCalled();
  });
});

describe('Moved to the Microsoft Store notice', () => {
  const notice = { ok: true, due: true, title: 'LocalGateKeys has moved to the Microsoft Store', text: 'Your vault stays where it is.' };

  it('comes first after unlock and opens the Store on request', async () => {
    const api = fakeApi({ store_move_notice: vi.fn().mockResolvedValue(notice),
      store_move_answer: vi.fn().mockResolvedValue({ ok: true }),
      updates_reminder: vi.fn(), rating_prompt: vi.fn() });
    render(Home, { vault: UNLOCKED });
    expect(await screen.findByText('Your vault stays where it is.')).toBeInTheDocument();
    expect(api.updates_reminder).not.toHaveBeenCalled();
    expect(api.rating_prompt).not.toHaveBeenCalled();
    await fireEvent.click(screen.getByRole('button', { name: 'Open Microsoft Store' }));
    await waitFor(() => expect(api.store_move_answer).toHaveBeenCalledWith(true));
  });

  it('Later sends false; builds without the notice fall through to the update reminder', async () => {
    let api = fakeApi({ store_move_notice: vi.fn().mockResolvedValue(notice), store_move_answer: vi.fn().mockResolvedValue({ ok: true }) });
    const first = render(Home, { vault: UNLOCKED });
    await fireEvent.click(await screen.findByRole('button', { name: 'Later' }));
    await waitFor(() => expect(api.store_move_answer).toHaveBeenCalledWith(false));
    first.unmount();
    api = fakeApi({ store_move_notice: vi.fn().mockResolvedValue({ ok: true, due: false }),
      updates_reminder: vi.fn().mockResolvedValue({ ok: true, due: true, title: 'Check for updates?', text: 'Old.' }) });
    render(Home, { vault: UNLOCKED });
    await screen.findByRole('button', { name: 'Check now' });
    expect(api.updates_reminder).toHaveBeenCalled();
  });
});

describe('CodesCard', () => {
  const code = (id, title, extra) => ({ ref: { source: 'credential', id, kind: 'web' }, title, username: 'ann',
    origin: null, icon: null, ...extra });

  it('shows live codes on the home screen and copies one on click', async () => {
    const api = fakeApi({ codes_list: vi.fn().mockResolvedValue({ ok: true, codes: [
      code('a1', 'Alpha', { code: '123 456', remaining: 20, period: 30 }),
      code('b1', 'Bank', { hidden: true }),
    ] }) });
    render(Home, { vault: UNLOCKED });
    expect(await screen.findByRole('region', { name: '2FA codes' })).toBeInTheDocument();
    expect(screen.getByText('123 456')).toBeInTheDocument();
    expect(screen.getByText('Hidden · click to copy')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Copy 2FA code for Alpha' }));
    expect(api.item_copy).toHaveBeenCalledWith({ source: 'credential', id: 'a1', kind: 'web' }, 'totp');
  });

  it('stays out of the way when no login has 2FA', async () => {
    const api = fakeApi();
    render(CodesCard);
    await waitFor(() => expect(api.codes_list).toHaveBeenCalled());
    expect(screen.queryByRole('region', { name: '2FA codes' })).toBeNull();
  });

  it('collapses long lists behind Show all', async () => {
    fakeApi({ codes_list: vi.fn().mockResolvedValue({ ok: true, codes: [1, 2, 3, 4, 5, 6].map((n) =>
      code(`c${n}`, `Site ${n}`, { code: `00${n} 000`, remaining: 20, period: 30 })) }) });
    render(CodesCard);
    expect(await screen.findByText('Site 4')).toBeInTheDocument();
    expect(screen.queryByText('Site 5')).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'Show all 6' }));
    expect(screen.getByText('Site 6')).toBeInTheDocument();
  });
});

describe('CodesCard collapse', () => {
  const codes = [1, 2, 3, 4, 5, 6, 7].map((n) => ({ ref: { source: 'credential', id: `c${n}`, kind: 'web' }, title: `Site ${n}`,
    username: 'ann', origin: null, icon: null, code: `00${n} 000`, remaining: 20, period: 30 }));

  it('collapses to the header row, renders no codes, and remembers the choice', async () => {
    const api = fakeApi({ codes_list: vi.fn().mockResolvedValue({ ok: true, codes, collapsed: false }) });
    const { container } = render(CodesCard);
    expect(await screen.findByText('001 000')).toBeInTheDocument();
    const toggle = screen.getByRole('button', { name: 'Collapse 2FA codes' });
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    await fireEvent.click(toggle);
    expect(api.codes_collapsed_set).toHaveBeenCalledWith(true);
    expect(screen.getByRole('button', { name: 'Expand 2FA codes' })).toHaveAttribute('aria-expanded', 'false');
    expect(container.textContent).not.toMatch(/00\d 000/);
    expect(screen.queryByRole('button', { name: /Show all/ })).toBeNull();
    expect(screen.getByRole('region', { name: '2FA codes' })).toHaveTextContent('2FA codes · 7');
  });

  it('starts collapsed when the saved choice says so', async () => {
    fakeApi({ codes_list: vi.fn().mockResolvedValue({ ok: true, codes, collapsed: true }) });
    const { container } = render(CodesCard);
    expect(await screen.findByRole('button', { name: 'Expand 2FA codes' })).toBeInTheDocument();
    expect(container.textContent).not.toMatch(/00\d 000/);
    await fireEvent.click(screen.getByRole('button', { name: 'Expand 2FA codes' }));
    expect(screen.getByText('004 000')).toBeInTheDocument();
  });
});

describe('Live language switch', () => {
  it('re-renders a translated label when language_changed fires', async () => {
    const api = fakeApi({ i18n_bundle: vi.fn().mockResolvedValue({ ok: true, lang: 'de', messages: { 'settings.language.label': 'Sprache' } }) });
    render(Label);
    expect(screen.getByTestId('label')).toHaveTextContent('Language');
    emit('language_changed', { lang: 'de' });
    await waitFor(() => expect(screen.getByTestId('label')).toHaveTextContent('Sprache'));
    expect(api.i18n_bundle).toHaveBeenCalled();
  });
});

describe('Home refresh (section 1)', () => {
  it('search says "Search your vault"', async () => {
    fakeApi();
    render(Home, { vault: UNLOCKED });
    expect(await screen.findByPlaceholderText('Search your vault')).toBeInTheDocument();
  });

  it('overview has three boxes and no Generator; Coming up opens Reminders', async () => {
    fakeApi();
    const onreminders = vi.fn();
    render(Overview, { overview: { health: { score: 50, label: 'Fair', weak: 1, reused: 0, no_2fa: 1 },
      reminders: [{ date: '1 Dec', label: 'Passport renewal', meta: 'in 12 days', overdue: false }],
      backup: { last_at: null, warning: '', stale: true } }, onreminders });
    expect(screen.getByText('Password health')).toBeInTheDocument();
    expect(screen.getByText('Backup & recovery')).toBeInTheDocument();
    expect(screen.queryByText('Generator')).toBeNull();
    expect(screen.queryByText('Open the password generator')).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: /Coming up/ }));
    expect(onreminders).toHaveBeenCalled();
  });

  it('the selected login row offers Copy user and Copy password', async () => {
    const api = fakeApi();
    render(Home, { vault: UNLOCKED });
    const row = await screen.findByRole('option', { name: /Alpha/ });
    expect(within(row).queryByRole('button', { name: 'Copy user' })).toBeNull();
    await fireEvent.click(row);
    await fireEvent.click(await within(row).findByRole('button', { name: 'Copy user' }));
    expect(api.item_copy).toHaveBeenCalledWith(ALPHA.ref, 'username');
    await fireEvent.click(within(row).getByRole('button', { name: 'Copy password' }));
    expect(api.item_copy).toHaveBeenCalledWith(ALPHA.ref, 'password');
  });

  it('detail pane: one Open website, a Copy per field, Share and Delete under More', async () => {
    const api = fakeApi();
    const onshare = vi.fn();
    render(DetailPane, { selected: ALPHA.ref, onedit: vi.fn(), onshare });
    await screen.findByText('123 456');
    expect(screen.getAllByRole('button', { name: 'Open website' })).toHaveLength(1);
    expect(screen.getByRole('button', { name: 'Copy username' })).toHaveTextContent('Copy');
    expect(screen.getByRole('button', { name: 'Copy 2FA code' })).toHaveTextContent('Copy');
    expect(screen.queryByRole('button', { name: 'Share' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'More actions' }));
    await fireEvent.click(screen.getByRole('menuitem', { name: 'Share' }));
    expect(onshare).toHaveBeenCalledWith(ALPHA.ref);
    await fireEvent.click(screen.getByRole('button', { name: 'More actions' }));
    await fireEvent.click(screen.getByRole('menuitem', { name: 'Delete' }));
    await waitFor(() => expect(api.item_trash).toHaveBeenCalledWith(ALPHA.ref));
  });
});

describe('Home editors belong to one item', () => {
  const NOTE2 = { ...NOTE, ref: { source: 'typed', id: 'n2', kind: 'note' }, title: 'Wifi', favorite: false };
  const BETA = { ...ALPHA, ref: { source: 'credential', id: 'a3', kind: 'web' }, title: 'Beta', username: 'bob' };
  const list = (items) => vi.fn().mockResolvedValue({ ok: true, items, count: items.length, chips: { attention: 0, no2fa: 0, expiring: 0 },
    context: { title: 'All items', text: '' }, empty: null });
  const loginView = (ref) => ({ ok: true, draft_id: `d-${ref.id}`, kind: 'web', is_new: false, label: ref.id === 'a1' ? 'Alpha' : 'Beta',
    label_hint: '', urls: [{ url: '', match: 'exact_origin' }], username: ref.id === 'a1' ? 'ann' : 'bob', password_set: false,
    favorite: false, tags: [], notes: '', totp_configured: false, policy: {}, errors: [], strength: null, dirty: false });
  afterEach(() => vi.restoreAllMocks());
  // The in-app "Discard your changes?" dialog (never the browser's window.confirm).
  const discardDialog = () => screen.findByRole('dialog', { name: 'Discard your changes?' });
  async function answerDiscard(label) {
    await discardDialog();
    await fireEvent.click(screen.getByRole('button', { name: label }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Discard your changes?' })).toBeNull());
  }

  it('opening another typed item asks first, and the save goes to the item whose form is shown', async () => {
    const api = fakeApi({
      items_list: list([NOTE, NOTE2]),
      typed_open: vi.fn(async (ref) => ({ ok: true, kind: 'note', title: ref.id === 'n1' ? 'Router' : 'Wifi', tags: [], favorite: false,
        collection_ids: [], revision: 1, values: { body: `body ${ref.id}` }, protected_present: {} })),
      typed_save: vi.fn().mockResolvedValue({ ok: true, ref: NOTE2.ref }),
    });
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    render(Home, { vault: UNLOCKED });
    await fireEvent.dblClick(await screen.findByRole('option', { name: /Router/ }));
    await fireEvent.input(await screen.findByDisplayValue('Router'), { target: { value: 'Router (edited)' } });
    await fireEvent.dblClick(screen.getByRole('option', { name: /Router/ })); // the open item again: kept as is
    expect(screen.queryByRole('dialog', { name: 'Discard your changes?' })).toBeNull();
    await fireEvent.dblClick(screen.getByRole('option', { name: /Wifi/ }));
    await discardDialog();
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Keep editing' }))); // the safe answer
    await answerDiscard('Keep editing');
    expect(screen.getByDisplayValue('Router (edited)')).toBeInTheDocument(); // kept: the person said no
    expect(api.typed_open).toHaveBeenCalledTimes(1);
    await fireEvent.dblClick(screen.getByRole('option', { name: /Wifi/ }));
    await answerDiscard('Discard');
    expect(await screen.findByDisplayValue('Wifi')).toBeInTheDocument();
    expect(confirm).not.toHaveBeenCalled();
    expect(screen.queryByDisplayValue('Router (edited)')).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(api.typed_save).toHaveBeenCalled());
    const [ref, kind, data] = api.typed_save.mock.calls[0];
    expect(ref).toEqual(NOTE2.ref);
    expect(kind).toBe('note');
    expect(data.title).toBe('Wifi');
    expect(data.values).toEqual({ body: 'body n2' });
  });

  it('an unchanged typed editor gives way to another item without asking', async () => {
    const api = fakeApi({
      items_list: list([NOTE, NOTE2]),
      typed_open: vi.fn(async (ref) => ({ ok: true, kind: 'note', title: ref.id === 'n1' ? 'Router' : 'Wifi', tags: [], favorite: false,
        collection_ids: [], revision: 1, values: { body: '' }, protected_present: {} })),
    });
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    render(Home, { vault: UNLOCKED });
    await fireEvent.dblClick(await screen.findByRole('option', { name: /Router/ }));
    await screen.findByDisplayValue('Router');
    await fireEvent.dblClick(screen.getByRole('option', { name: /Wifi/ }));
    expect(await screen.findByDisplayValue('Wifi')).toBeInTheDocument();
    expect(confirm).not.toHaveBeenCalled();
    expect(api.typed_open).toHaveBeenCalledWith(NOTE2.ref);
  });

  it('opening another login asks about a typed new password, closes the old draft and starts clean', async () => {
    const api = fakeApi({ items_list: list([ALPHA, BETA]), login_open: vi.fn(async (ref) => loginView(ref)) });
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true);
    render(Home, { vault: UNLOCKED });
    await fireEvent.dblClick(await screen.findByRole('option', { name: /Alpha/ }));
    await screen.findByDisplayValue('ann');
    await fireEvent.click(screen.getByRole('button', { name: 'Change' }));
    await fireEvent.input(screen.getByLabelText('New password'), { target: { value: 'secret-for-alpha' } });
    await fireEvent.dblClick(screen.getByRole('option', { name: /Beta/ }));
    await answerDiscard('Discard');
    expect(confirm).not.toHaveBeenCalled();
    await waitFor(() => expect(api.login_close).toHaveBeenCalledWith('d-a1'));
    expect(await screen.findByDisplayValue('bob')).toBeInTheDocument();
    expect(screen.queryByLabelText('New password')).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(api.login_save).toHaveBeenCalledWith('d-a3'));
    expect(api.login_update).not.toHaveBeenCalledWith(expect.anything(), { password: 'secret-for-alpha' });
  });

  it('a login with unsaved edits stays open when the person keeps them', async () => {
    const api = fakeApi({ items_list: list([ALPHA, BETA]), login_open: vi.fn(async (ref) => loginView(ref)) });
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    render(Home, { vault: UNLOCKED });
    await fireEvent.dblClick(await screen.findByRole('option', { name: /Alpha/ }));
    await fireEvent.input(await screen.findByDisplayValue('ann'), { target: { value: 'anne' } });
    await fireEvent.dblClick(screen.getByRole('option', { name: /Beta/ }));
    await discardDialog();
    // A second close request while the question is open does not stack another dialog.
    await fireEvent.dblClick(screen.getByRole('option', { name: /Beta/ }));
    await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.getAllByRole('dialog', { name: 'Discard your changes?' })).toHaveLength(1);
    // Escape answers the open question with the safe "Keep editing".
    await fireEvent.keyDown(screen.getByRole('button', { name: 'Keep editing' }), { key: 'Escape' });
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Discard your changes?' })).toBeNull());
    expect(confirm).not.toHaveBeenCalled();
    expect(api.login_close).not.toHaveBeenCalled();
    expect(api.login_open).toHaveBeenCalledTimes(1);
    expect(screen.getByDisplayValue('anne')).toBeInTheDocument();
  });

  it('Escape and Cancel on an edited login ask in the app dialog: Keep editing stays, Discard closes', async () => {
    const api = fakeApi({ items_list: list([ALPHA, BETA]), login_open: vi.fn(async (ref) => loginView(ref)) });
    const confirm = vi.spyOn(window, 'confirm');
    render(Home, { vault: UNLOCKED });
    await fireEvent.dblClick(await screen.findByRole('option', { name: /Alpha/ }));
    await fireEvent.input(await screen.findByDisplayValue('ann'), { target: { value: 'anne' } });
    await fireEvent.keyDown(screen.getByDisplayValue('anne'), { key: 'Escape' });
    await answerDiscard('Keep editing');
    expect(screen.getByDisplayValue('anne')).toBeInTheDocument();
    expect(api.login_close).not.toHaveBeenCalled();
    await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    await answerDiscard('Discard');
    await waitFor(() => expect(api.login_close).toHaveBeenCalledWith('d-a1'));
    await waitFor(() => expect(screen.queryByDisplayValue('anne')).toBeNull());
    expect(confirm).not.toHaveBeenCalled();
  });

  it('Escape and Cancel on an edited typed item ask in the app dialog: Keep editing stays, Discard closes', async () => {
    fakeApi({
      items_list: list([NOTE, NOTE2]),
      typed_open: vi.fn(async () => ({ ok: true, kind: 'note', title: 'Router', tags: [], favorite: false,
        collection_ids: [], revision: 1, values: { body: '' }, protected_present: {} })),
    });
    const confirm = vi.spyOn(window, 'confirm');
    render(Home, { vault: UNLOCKED });
    await fireEvent.dblClick(await screen.findByRole('option', { name: /Router/ }));
    await fireEvent.input(await screen.findByDisplayValue('Router'), { target: { value: 'Router 2' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    await answerDiscard('Keep editing');
    expect(screen.getByDisplayValue('Router 2')).toBeInTheDocument();
    await fireEvent.keyDown(screen.getByDisplayValue('Router 2'), { key: 'Escape' });
    await answerDiscard('Discard');
    await waitFor(() => expect(screen.queryByDisplayValue('Router 2')).toBeNull());
    expect(confirm).not.toHaveBeenCalled();
  });

  it('an unchanged editor closes on Escape without asking', async () => {
    fakeApi({ items_list: list([ALPHA, BETA]), login_open: vi.fn(async (ref) => loginView(ref)) });
    render(Home, { vault: UNLOCKED });
    await fireEvent.dblClick(await screen.findByRole('option', { name: /Alpha/ }));
    await fireEvent.keyDown(await screen.findByDisplayValue('ann'), { key: 'Escape' });
    await waitFor(() => expect(screen.queryByDisplayValue('ann')).toBeNull());
    expect(screen.queryByRole('dialog', { name: 'Discard your changes?' })).toBeNull();
  });

  it('the sidebar password generator asks before replacing an edited login and closes its draft', async () => {
    const api = fakeApi({ items_list: list([ALPHA, BETA]), login_open: vi.fn(async (ref) => loginView(ref)) });
    const nav = await api.nav_get();
    nav.groups[2].entries.push({ label: 'Password generator', icon: 'nav.generator', token: null, count: null, action: 'password_generator_clicked' });
    api.nav_get.mockResolvedValue(nav);
    render(Home, { vault: UNLOCKED });
    await fireEvent.dblClick(await screen.findByRole('option', { name: /Alpha/ }));
    await fireEvent.input(await screen.findByDisplayValue('ann'), { target: { value: 'anne' } });
    await fireEvent.click(await screen.findByRole('button', { name: /Password generator/ }));
    await answerDiscard('Keep editing');
    expect(screen.getByDisplayValue('anne')).toBeInTheDocument(); // kept: the person said no
    expect(screen.queryByRole('dialog', { name: /generator/i })).toBeNull();
    expect(api.login_close).not.toHaveBeenCalled();
    await fireEvent.click(screen.getByRole('button', { name: /Password generator/ }));
    await answerDiscard('Discard');
    expect(await screen.findByRole('dialog', { name: /generator/i })).toBeInTheDocument();
    await waitFor(() => expect(api.login_close).toHaveBeenCalledWith('d-a1'));
    expect(screen.queryByDisplayValue('anne')).toBeNull();
  });
});
