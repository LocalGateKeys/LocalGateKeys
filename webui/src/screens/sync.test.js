import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import SyncPage from '../components/SyncPage.svelte';
import { emit, fakeApi } from '../test/fakeApi.js';

afterEach(() => { delete window.pywebview; vi.useRealTimers(); });

const card = (key, title, actions) => ({ key, title, state: 'off', state_text: 'Not set up', last_sync_text: '', banner: null,
  hint: '', members_heading: 'Devices', members: [], issues: [], actions });
const VIEW = { ok: true, intro: 'Keep this vault in step.', status_line: '', banner: null, skipped: [], available: true, busy: false,
  advice: 'Write this password down. Never reuse an earlier sync password.',
  cards: [card('wifi', 'Wi-Fi sync', [{ id: 'wifi-enable', label: 'Turn on Wi-Fi sync', primary: true }, { id: 'show-qr', label: 'Show pairing code', primary: false }]),
    card('folder', 'Cloud folder', [{ id: 'create-group', label: 'Create sync group', primary: true }, { id: 'leave', label: 'Stop syncing this PC', primary: false }])] };

function api(overrides = {}) {
  return fakeApi({ sync_view: vi.fn().mockResolvedValue(VIEW), sync_refresh: vi.fn().mockResolvedValue(VIEW), ...overrides });
}

describe('SyncPage', () => {
  it('offers Find again for an unreachable paired PC and shows the not-this-device refusal', async () => {
    const lost = { ...VIEW, cards: [{ ...VIEW.cards[0], banner: { kind: 'unreachable', severity: 'notice', text: 'Not reached.' } }, VIEW.cards[1]] };
    const a = api({
      sync_view: vi.fn().mockResolvedValue(lost), sync_refresh: vi.fn().mockResolvedValue(lost),
      sync_find_again_qr: vi.fn()
        .mockResolvedValueOnce({ ok: false, error: { code: 'not-this-device', message: 'This code is from a device this PC is not paired with.' } })
        .mockResolvedValueOnce({ ...VIEW, message: 'Found the other device.' }),
    });
    render(SyncPage, { onclose: vi.fn() });
    expect(await screen.findByText("Can't find your PC on this network")).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Find again' }));
    await fireEvent.input(screen.getByLabelText('Code text'), { target: { value: 'lgk-pair:xyz' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
    expect(await screen.findByText(/not paired with/)).toBeInTheDocument();
    await fireEvent.input(screen.getByLabelText('Code text'), { target: { value: 'lgk-pair:abc' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
    await waitFor(() => expect(a.sync_find_again_qr).toHaveBeenLastCalledWith('lgk-pair:abc'));
    await waitFor(() => expect(screen.queryByText("Can't find your PC on this network")).toBeNull());
  });

  it('shows how many items were combined from two devices only when there are some', async () => {
    const v = { ...VIEW, status_line: '1 conflict copy made since unlock: the same detail was changed on two devices. Look for items marked as conflict copies.',
      merged_text: 'Changes from two devices were combined in 3 items since you unlocked.' };
    api({ sync_view: vi.fn().mockResolvedValue(v), sync_refresh: vi.fn().mockResolvedValue(v) });
    const { unmount } = render(SyncPage, { onclose: vi.fn() });
    expect(await screen.findByText('Changes from two devices were combined in 3 items since you unlocked.')).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent('the same detail was changed on two devices');
    unmount();
    api();
    render(SyncPage, { onclose: vi.fn() });
    expect(await screen.findByText('Keep this vault in step.')).toBeInTheDocument();
    expect(screen.queryByTestId('sync-merged')).toBeNull();
  });

  it('shows the This device line only when there is one', async () => {
    const v = { ...VIEW, own_id: 'This device: Desk PC · Device 1a2b3c4d' };
    api({ sync_view: vi.fn().mockResolvedValue(v), sync_refresh: vi.fn().mockResolvedValue(v) });
    render(SyncPage, { onclose: vi.fn() });
    expect(await screen.findByText('This device: Desk PC · Device 1a2b3c4d')).toBeInTheDocument();
  });

  it('creates a group with a folder from Python and clears the passwords', async () => {
    const a = api({
      sync_choose_folder: vi.fn().mockResolvedValue({ ok: true, token: 't1', path: 'C:\\Cloud' }),
      sync_password_check: vi.fn().mockResolvedValue({ ok: true, label: 'Strong', message: 'Good.' }),
      sync_create: vi.fn().mockResolvedValue({ ...VIEW, message: 'Sync group created.' }),
    });
    render(SyncPage, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Create sync group' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Browse…' }));
    expect(await screen.findByText('C:\\Cloud')).toBeInTheDocument();
    await fireEvent.input(screen.getByLabelText('Sync password'), { target: { value: 'violet-orbit-cactus-91' } });
    await fireEvent.input(screen.getByLabelText('Enter it again'), { target: { value: 'violet-orbit-cactus-91' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
    await waitFor(() => expect(a.sync_create).toHaveBeenCalledWith('t1', 'violet-orbit-cactus-91', 'violet-orbit-cactus-91'));
    await waitFor(() => expect(screen.queryByLabelText('Sync password')).not.toBeInTheDocument());
  });

  // Remove a device: one Remove… per device, then "Do you still have it?" (spec 2026-11-26, section A).
  const member = (id, name) => ({ id, name, detail: '', is_self: false, removable: true });
  const joinedView = () => ({ ...VIEW, cards: [VIEW.cards[0], {
    ...card('folder', 'Cloud folder', [{ id: 'remove-device', label: 'Remove a device…', primary: false }, { id: 'leave', label: 'Stop syncing this PC', primary: false }]),
    members: [{ id: 'me', name: 'This PC', detail: 'This PC', is_self: true, removable: false }, member('d2', 'Laptop')] }] });
  function removeApi(extra = {}) {
    const joined = joinedView();
    return api({
      sync_view: vi.fn().mockResolvedValue(joined), sync_refresh: vi.fn().mockResolvedValue(joined),
      sync_remove_info: vi.fn().mockResolvedValue({ ok: true, lost_needs_password: true, devices: [{ id: 'd2', name: 'Laptop', detail: '' }] }),
      sync_password_check: vi.fn().mockResolvedValue({ ok: true, label: 'Strong', message: 'Good.' }),
      ...extra,
    });
  }
  async function openRemove() {
    const row = await screen.findByRole('group', { name: 'Laptop' });
    await fireEvent.click(within(row).getByRole('button', { name: 'Remove…' }));
    return screen.findByRole('dialog', { name: 'Do you still have Laptop?' });
  }

  it('remove asks still-have first', async () => {
    removeApi();
    render(SyncPage, { onclose: vi.fn() });
    const ask = await openRemove();
    expect(within(ask).getByRole('button', { name: 'Yes, I still have it' })).toBeInTheDocument();
    expect(within(ask).getByRole('button', { name: "No, it's lost or stolen" })).toBeInTheDocument();
    expect(within(ask).queryByLabelText('Sync password')).toBeNull();
    // This PC has no Remove… button.
    expect(within(screen.getByRole('group', { name: 'This PC' })).queryByRole('button')).toBeNull();
    await fireEvent.click(within(ask).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Do you still have Laptop?' })).toBeNull());
  });

  it('yes path shows no password field and calls sync_remove_device with lost=false', async () => {
    const a = removeApi({ sync_remove_device: vi.fn().mockResolvedValue({ ...joinedView(), message: 'Laptop was removed. Your other devices update on their own.' }) });
    const seen = [];
    window.addEventListener('lgk', (e) => { if (e.detail.name === 'toast') seen.push(e.detail.detail); });
    render(SyncPage, { onclose: vi.fn() });
    const ask = await openRemove();
    await fireEvent.click(within(ask).getByRole('button', { name: 'Yes, I still have it' }));
    const plain = await screen.findByRole('dialog', { name: 'Remove Laptop from sync?' });
    expect(within(plain).getByText(/Your sync password stays the same/)).toBeInTheDocument();
    expect(within(plain).getByText(/Lost or stolen\? Choose that instead/)).toBeInTheDocument();
    expect(within(plain).queryByLabelText('Sync password')).toBeNull();
    await fireEvent.click(within(plain).getByRole('button', { name: 'Remove' }));
    await waitFor(() => expect(a.sync_remove_device).toHaveBeenCalledWith('folder', 'd2', false));
    await waitFor(() => expect(seen.some((d) => d.title === 'Laptop was removed. Your other devices update on their own.')).toBe(true));
    expect(screen.queryByRole('dialog', { name: 'What to do now' })).toBeNull();
  });

  it('lost path shows two password fields and the checklist', async () => {
    const a = removeApi({ sync_remove_device: vi.fn().mockResolvedValue({ ...joinedView(), message: 'Laptop was removed from sync.', checklist: ['Change passwords.', 'Sign it out.'] }) });
    render(SyncPage, { onclose: vi.fn() });
    const ask = await openRemove();
    await fireEvent.click(within(ask).getByRole('button', { name: "No, it's lost or stolen" }));
    const lost = await screen.findByRole('dialog', { name: 'I lost a device' });
    await fireEvent.input(within(lost).getByLabelText('Sync password'), { target: { value: 'violet-orbit-cactus-91' } });
    await fireEvent.input(within(lost).getByLabelText('Enter it again'), { target: { value: 'violet-orbit-cactus-91' } });
    expect(within(lost).getAllByText(/Remove Laptop from sync\?/)).toHaveLength(1);
    await fireEvent.click(within(lost).getByRole('button', { name: 'Remove and change password' }));
    await waitFor(() => expect(a.sync_remove_device).toHaveBeenCalledWith('folder', 'd2', true, 'violet-orbit-cactus-91', 'violet-orbit-cactus-91'));
    const sheet = await screen.findByRole('dialog', { name: 'What to do now' });
    expect(within(sheet).getByText('Change passwords.')).toBeInTheDocument();
    await fireEvent.click(within(sheet).getByRole('button', { name: 'OK' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'What to do now' })).toBeNull());
  });

  it('Wi-Fi-only group: no password sentence, no cloud-folder hint, and lost removes without a password', async () => {
    const a = removeApi({
      sync_remove_info: vi.fn().mockResolvedValue({ ok: true, lost_needs_password: false, devices: [{ id: 'd2', name: 'Laptop', detail: '' }] }),
      sync_remove_device: vi.fn().mockResolvedValue({ ...joinedView(), message: 'Laptop was removed.', checklist: ['Change passwords.'] }),
    });
    render(SyncPage, { onclose: vi.fn() });
    let ask = await openRemove();
    await fireEvent.click(within(ask).getByRole('button', { name: 'Yes, I still have it' }));
    let plain = await screen.findByRole('dialog', { name: 'Remove Laptop from sync?' });
    expect(within(plain).getByText('Laptop stops syncing with your devices. It keeps what it already has.')).toBeInTheDocument();
    expect(within(plain).queryByText(/sync password/)).toBeNull();
    expect(within(plain).queryByText(/cloud folder/)).toBeNull();
    await fireEvent.click(within(plain).getByRole('button', { name: 'Cancel' }));
    ask = await openRemove();
    await fireEvent.click(within(ask).getByRole('button', { name: "No, it's lost or stolen" }));
    plain = await screen.findByRole('dialog', { name: 'Remove Laptop from sync?' });
    expect(within(plain).queryByLabelText('Sync password')).toBeNull();
    expect(within(plain).queryByText(/sync password/)).toBeNull();
    await fireEvent.click(within(plain).getByRole('button', { name: 'Remove' }));
    await waitFor(() => expect(a.sync_remove_device).toHaveBeenCalledWith('folder', 'd2', true));
    expect(await screen.findByRole('dialog', { name: 'What to do now' })).toBeInTheDocument();
  });

  it('says so when the device is no longer in the group', async () => {
    removeApi({ sync_remove_info: vi.fn().mockResolvedValue({ ok: true, lost_needs_password: true, devices: [] }) });
    const seen = [];
    window.addEventListener('lgk', (e) => { if (e.detail.name === 'toast') seen.push(e.detail.detail); });
    render(SyncPage, { onclose: vi.fn() });
    const row = await screen.findByRole('group', { name: 'Laptop' });
    await fireEvent.click(within(row).getByRole('button', { name: 'Remove…' }));
    await waitFor(() => expect(seen.some((d) => d.title === 'That device is no longer in this sync group.')).toBe(true));
    expect(screen.queryByRole('dialog', { name: 'Do you still have Laptop?' })).toBeNull();
  });

  it('no separate lost button', async () => {
    removeApi();
    render(SyncPage, { onclose: vi.fn() });
    await screen.findByRole('group', { name: 'Laptop' });
    expect(screen.queryByRole('button', { name: 'I lost a device…' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Remove a device…' })).toBeNull(); // one Remove… per device instead
  });

  it('on the free plan shows the Pro card instead of the setup cards', async () => {
    const free = { ...VIEW, pro: false, pro_text: 'Device sync is part of LocalGateKeys Pro.' };
    api({ sync_view: vi.fn().mockResolvedValue(free), sync_refresh: vi.fn().mockResolvedValue(free) });
    const onlicence = vi.fn();
    render(SyncPage, { onclose: vi.fn(), onlicence });
    expect(await screen.findByText('Device sync is part of LocalGateKeys Pro.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Create sync group' })).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'Enter license' }));
    expect(onlicence).toHaveBeenCalled();
  });

  it('on the free plan with licence-only sync keeps pairing available under the Pro card', async () => {
    const free = { ...VIEW, pro: false, licence_only: true, pro_text: 'Device sync is part of LocalGateKeys Pro.' };
    api({ sync_view: vi.fn().mockResolvedValue(free), sync_refresh: vi.fn().mockResolvedValue(free) });
    render(SyncPage, { onclose: vi.fn(), onlicence: vi.fn() });
    expect(await screen.findByText('Device sync is part of LocalGateKeys Pro.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Show pairing code' })).not.toBeDisabled();
  });

  it('shows the pairing code and cancels the offer on close', async () => {
    const a = api({
      sync_qr_show: vi.fn().mockResolvedValue({ ok: true, offer_id: 'o1', code: '123-456', image: 'data:image/png;base64,AA', countdown: '2:00' }),
      sync_qr_close: vi.fn().mockResolvedValue({ ok: true }),
    });
    render(SyncPage, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Show pairing code' }));
    expect(await screen.findByText('Code: 123-456')).toBeInTheDocument();
    await fireEvent.click(within(screen.getByRole('dialog', { name: 'Pair a device' })).getByRole('button', { name: 'Close' }));
    expect(a.sync_qr_close).toHaveBeenCalledWith('o1');
  });

  it('a poll reply that arrives after Close does not bring the pairing dialog back', async () => {
    let answer;
    const poll = vi.fn(() => new Promise((resolve) => { answer = resolve; }));
    api({
      sync_qr_show: vi.fn().mockResolvedValue({ ok: true, offer_id: 'o1', code: '123-456', image: 'data:image/png;base64,AA', countdown: '2:00' }),
      sync_qr_poll: poll,
      sync_qr_close: vi.fn().mockResolvedValue({ ok: true }),
    });
    render(SyncPage, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Show pairing code' }));
    await screen.findByText('Code: 123-456');
    await waitFor(() => expect(poll).toHaveBeenCalledWith('o1'), { timeout: 3000 });
    await fireEvent.click(within(screen.getByRole('dialog', { name: 'Pair a device' })).getByRole('button', { name: 'Close' }));
    answer({ ok: true, state: 'waiting', countdown: '1:58' });
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByRole('dialog', { name: 'Pair a device' })).not.toBeInTheDocument();
  });

  it('asks Accept or Decline with the verification code before a scanned device joins', async () => {
    let decided = null;
    const confirm = { ok: true, state: 'confirm', seconds_left: 58, message: 'Alex iPhone wants to join.',
      device: { id: 'd1', name: 'Alex iPhone', code: '123 456', fingerprint: 'abcd ef01 2345 6789' } };
    const pairedState = { ok: true, state: 'paired', device: { id: 'd1', name: 'd1…', fingerprint: 'abcd ef01 2345 6789' },
      message: 'Paired: d1….' };
    const poll = vi.fn(async (_id, decision) => {
      if (decision) decided = decision;
      return decided === 'accept' ? pairedState : confirm;
    });
    api({
      sync_qr_show: vi.fn().mockResolvedValue({ ok: true, offer_id: 'o1', code: '123-456', image: 'data:image/png;base64,AA', countdown: '2:00' }),
      sync_qr_poll: poll,
      sync_qr_close: vi.fn().mockResolvedValue({ ok: true }),
      sync_firewall_status: vi.fn().mockResolvedValue({ ok: true, supported: false }),
    });
    render(SyncPage, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Show pairing code' }));
    const prompt = await screen.findByRole('alertdialog', { name: 'Accept this device?' }, { timeout: 3000 });
    expect(within(prompt).getByText('Add Alex iPhone?')).toBeInTheDocument();
    expect(within(prompt).getByText('123 456')).toBeInTheDocument();
    await fireEvent.click(within(prompt).getByRole('button', { name: 'Accept' }));
    await waitFor(() => expect(poll).toHaveBeenCalledWith('o1', 'accept'));
    expect(await screen.findByText('Paired: d1…')).toBeInTheDocument();
    expect(screen.queryByRole('alertdialog', { name: 'Accept this device?' })).not.toBeInTheDocument();
  });

  it('Decline answers the prompt and closes the code', async () => {
    let decided = null;
    const poll = vi.fn(async (_id, decision) => {
      if (decision) decided = decision;
      return decided === 'decline'
        ? { ok: true, state: 'declined', message: 'Declined. The device was not added.' }
        : { ok: true, state: 'confirm', seconds_left: 30, message: 'PC wants to join.', device: { id: 'd2', name: 'PC', code: '654 321', fingerprint: '' } };
    });
    api({
      sync_qr_show: vi.fn().mockResolvedValue({ ok: true, offer_id: 'o2', code: '1', image: 'data:image/png;base64,AA', countdown: '2:00' }),
      sync_qr_poll: poll,
      sync_qr_close: vi.fn().mockResolvedValue({ ok: true }),
      sync_firewall_status: vi.fn().mockResolvedValue({ ok: true, supported: false }),
    });
    render(SyncPage, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Show pairing code' }));
    const prompt = await screen.findByRole('alertdialog', { name: 'Accept this device?' }, { timeout: 3000 });
    await fireEvent.click(within(prompt).getByRole('button', { name: 'Decline' }));
    await waitFor(() => expect(poll).toHaveBeenCalledWith('o2', 'decline'));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Pair a device' })).not.toBeInTheDocument());
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
  });

  it('re-reads the view when sync publishes a status', async () => {
    const a = api();
    render(SyncPage, { onclose: vi.fn() });
    await screen.findByText('Wi-Fi sync');
    emit('sync.status', {});
    await waitFor(() => expect(a.sync_view).toHaveBeenCalled());
  });

  it('shows a refused leave as an error-free cancel', async () => {
    const a = api({ sync_leave: vi.fn().mockResolvedValue({ ok: false, error: { code: 'cancelled', message: 'Cancelled.' } }) });
    render(SyncPage, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Stop syncing this PC' }));
    expect(a.sync_leave).toHaveBeenCalled();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});

describe('SyncPage Wi-Fi pairing', () => {
  const SHOWN = { ok: true, offer_id: 'o1', code: '123-456', image: 'data:image/png;base64,AA', countdown: '2:00',
    address: '192.168.60.26:47821', hint: 'Phone and PC must be on the same Wi-Fi.', notice: '', size: 252, modules: 63 };

  it('keeps the QR at its crisp size beside the address and hint', async () => {
    api({ sync_qr_show: vi.fn().mockResolvedValue(SHOWN), sync_firewall_status: vi.fn().mockResolvedValue({ ok: true, supported: false }) });
    render(SyncPage, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Show pairing code' }));
    const img = await screen.findByAltText('Pairing QR code');
    expect(img).toHaveAttribute('width', '252');
    expect(img).toHaveAttribute('height', '252');
    expect(img.style.width).toBe('252px');
    const where = screen.getByLabelText('Where to connect');
    expect(img.parentElement).toBe(where.parentElement); // one row: QR and text side by side (wraps when narrow)
    expect(within(where).getByLabelText("This PC's address")).toHaveTextContent('192.168.60.26:47821');
    expect(within(where).getByText('Phone and PC must be on the same Wi-Fi.')).toBeInTheDocument();
  });

  it('shows the address in large text and the firewall button', async () => {
    const a = api({
      sync_qr_show: vi.fn().mockResolvedValue(SHOWN),
      sync_qr_close: vi.fn().mockResolvedValue({ ok: true }),
      sync_firewall_status: vi.fn().mockResolvedValue({ ok: true, supported: true, allowed: false, can_allow: true, profile: 'Private', advice: '' }),
      sync_firewall_allow: vi.fn().mockResolvedValue({ ok: true, supported: true, allowed: true, profile: 'Private', advice: '', message: 'Allowed.' }),
    });
    render(SyncPage, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Show pairing code' }));
    expect(await screen.findByLabelText("This PC's address")).toHaveTextContent('192.168.60.26:47821');
    expect(screen.getByText('Phone and PC must be on the same Wi-Fi.')).toBeInTheDocument();
    expect(await screen.findByText('Network profile: Private')).toBeInTheDocument();
    expect(a.sync_firewall_allow).not.toHaveBeenCalled(); // never without the button
    await fireEvent.click(screen.getByRole('button', { name: 'Allow through Windows Firewall' }));
    await waitFor(() => expect(a.sync_firewall_allow).toHaveBeenCalled());
    expect(await screen.findByText('Windows Firewall allows LocalGateKeys on this network.')).toBeInTheDocument();
  });

  it('steps the QR down by whole pixels per module in a narrow window', async () => {
    window.innerWidth = 300; // 60% is 180px: 63 modules x 2px = 126px, never a fractional module
    api({ sync_qr_show: vi.fn().mockResolvedValue(SHOWN), sync_firewall_status: vi.fn().mockResolvedValue({ ok: true, supported: false }) });
    render(SyncPage, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Show pairing code' }));
    const img = await screen.findByAltText('Pairing QR code');
    expect(img).toHaveAttribute('width', '126');
    window.innerWidth = 1024;
  });

  it('explains instead of offering the button on a Public network', async () => {
    const a = api({
      sync_qr_show: vi.fn().mockResolvedValue(SHOWN),
      sync_firewall_status: vi.fn().mockResolvedValue({ ok: true, supported: true, allowed: false, can_allow: false, profile: 'Public',
        advice: 'Windows treats this network as Public; set it to Private in Windows Settings › Network & internet.' }),
      sync_firewall_allow: vi.fn(),
    });
    render(SyncPage, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Show pairing code' }));
    expect(await screen.findByText(/Windows treats this network as Public/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Allow through Windows Firewall' })).not.toBeInTheDocument();
    expect(a.sync_firewall_allow).not.toHaveBeenCalled();
  });

  it('preselects the gateway LAN over a saved VirtualBox address (the owner\'s PC)', async () => {
    api({
      sync_qr_show: vi.fn().mockResolvedValue({ ok: true, choose_address: true, current: '192.168.60.26:47821', message: 'Choose.',
        addresses: [{ value: '192.168.60.26:47821', label: '192.168.60.26 (Ethernet)' }, { value: '192.168.56.1:47821', label: '192.168.56.1 (saved)' }] }),
    });
    render(SyncPage, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Show pairing code' }));
    expect(await screen.findByLabelText('192.168.60.26 (Ethernet)')).toBeChecked();
    expect(screen.getByLabelText('192.168.56.1 (saved)')).not.toBeChecked();
  });

  it('preselects a saved address that is offered for keeping', async () => {
    api({
      sync_qr_show: vi.fn().mockResolvedValue({ ok: true, choose_address: true, current: '192.168.137.1:47821', message: 'Keep it?',
        addresses: [{ value: '192.168.137.1:47821', label: '192.168.137.1 (saved)' }, { value: '192.168.1.9:47821', label: '192.168.1.9 (Wi-Fi)' }] }),
    });
    render(SyncPage, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Show pairing code' }));
    expect(await screen.findByLabelText('192.168.137.1 (saved)')).toBeChecked();
    expect(screen.getByLabelText('192.168.1.9 (Wi-Fi)')).not.toBeChecked();
  });

  it('hides the firewall button off Windows', async () => {
    api({
      sync_qr_show: vi.fn().mockResolvedValue(SHOWN),
      sync_firewall_status: vi.fn().mockResolvedValue({ ok: true, supported: false }),
    });
    render(SyncPage, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Show pairing code' }));
    await screen.findByText('Code: 123-456');
    expect(screen.queryByRole('button', { name: 'Allow through Windows Firewall' })).not.toBeInTheDocument();
  });

  it('shows the reason instead of a QR when nothing listens', async () => {
    api({ sync_qr_show: vi.fn().mockResolvedValue({ ok: false, error: { code: 'listen_failed', message: 'Wi-Fi sync could not start listening on 192.168.56.1:47821.' } }) });
    render(SyncPage, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Show pairing code' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('192.168.56.1:47821');
    expect(screen.queryByAltText('Pairing QR code')).not.toBeInTheDocument();
  });

  it('asks for the address when there are several, saves it and then shows the code', async () => {
    const show = vi.fn()
      .mockResolvedValueOnce({ ok: true, choose_address: true, current: '10.0.0.7:47821', message: 'Choose the address.',
        addresses: [{ value: '192.168.60.26:47821', label: '192.168.60.26 (Ethernet)' }, { value: '192.168.1.9:47821', label: '192.168.1.9 (Wi-Fi)' }] })
      .mockResolvedValueOnce(SHOWN);
    const a = api({
      sync_qr_show: show,
      sync_wifi_enable: vi.fn().mockResolvedValue({ ...VIEW }),
      sync_firewall_status: vi.fn().mockResolvedValue({ ok: true, supported: false }),
    });
    render(SyncPage, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Show pairing code' }));
    await fireEvent.click(await screen.findByLabelText('192.168.1.9 (Wi-Fi)'));
    await fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
    await waitFor(() => expect(a.sync_wifi_enable).toHaveBeenCalledWith('192.168.1.9:47821'));
    expect(await screen.findByText('Code: 123-456')).toBeInTheDocument();
  });
});

describe('SyncPage unmount', () => {
  it('cancels an open pairing code', async () => {
    const a = api({
      sync_qr_show: vi.fn().mockResolvedValue({ ok: true, offer_id: 'o9', code: '1', image: 'data:image/png;base64,AA', countdown: '2:00' }),
      sync_qr_close: vi.fn().mockResolvedValue({ ok: true }),
    });
    const { unmount } = render(SyncPage, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Show pairing code' }));
    await screen.findByText('Code: 1');
    unmount();
    await waitFor(() => expect(a.sync_qr_close).toHaveBeenCalledWith('o9'));
  });

  const ROLLBACK = { ...VIEW, rollback: {
    own: { kind: 'vault-rollback', severity: 'error', title: 'This vault is older than one your other devices have seen',
      text: 'Another device in your sync group saw a newer copy of this vault.', action: 'This was me — keep this copy' },
    peers: [{ kind: 'peer-vault-rollback', severity: 'notice', id: 'peer-1', text: 'Phone is now using an older copy of its vault.', action: 'Dismiss' }],
  } };

  it('shows the rollback warning and "This was me" calls sync_acknowledge_rollback', async () => {
    const cleared = { ...VIEW, rollback: { own: null, peers: [] }, message: 'You restored an older backup.' };
    const a = api({ sync_view: vi.fn().mockResolvedValue(ROLLBACK), sync_refresh: vi.fn().mockResolvedValue(ROLLBACK),
      sync_acknowledge_rollback: vi.fn().mockResolvedValue(cleared) });
    render(SyncPage, { onclose: vi.fn() });
    expect(await screen.findByRole('alert', { name: 'This vault is older than one your other devices have seen' })).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'This was me — keep this copy' }));
    await waitFor(() => expect(a.sync_acknowledge_rollback).toHaveBeenCalled());
    await waitFor(() => expect(screen.queryByRole('button', { name: 'This was me — keep this copy' })).toBeNull());
  });

  it('dismisses a peer rollback warning by device id', async () => {
    const cleared = { ...VIEW, rollback: { own: null, peers: [] } };
    const a = api({ sync_view: vi.fn().mockResolvedValue(ROLLBACK), sync_refresh: vi.fn().mockResolvedValue(ROLLBACK),
      sync_dismiss_peer_rollback: vi.fn().mockResolvedValue(cleared) });
    render(SyncPage, { onclose: vi.fn() });
    expect(await screen.findByText('Phone is now using an older copy of its vault.')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Dismiss' }));
    await waitFor(() => expect(a.sync_dismiss_peer_rollback).toHaveBeenCalledWith('peer-1'));
    await waitFor(() => expect(screen.queryByText('Phone is now using an older copy of its vault.')).toBeNull());
  });
});

// Device names (2026-11-27): this PC's own name, and a nickname for another device kept on this PC only.
describe('SyncPage device names', () => {
  const peer = { id: 'd2', name: 'Windows PC', detail: '', is_self: false, removable: true, renamable: true, nickname: '' };
  const named = (members, deviceName = { value: '', default: 'ILIAS-PC' }) => ({ ...VIEW, device_name: deviceName,
    cards: [VIEW.cards[0], { ...card('folder', 'Cloud folder', [{ id: 'remove-device', label: 'Remove a device…', primary: false }]),
      members: [{ id: 'me', name: 'Study PC', detail: 'This PC', is_self: true, removable: false, renamable: false, nickname: '' }, ...members] }] });

  it('renames another device on this PC only and can clear the nickname', async () => {
    const v = named([peer]);
    const after = named([{ ...peer, name: 'Work laptop', nickname: 'Work laptop' }]);
    const a = api({ sync_view: vi.fn().mockResolvedValue(v), sync_refresh: vi.fn().mockResolvedValue(v),
      sync_rename_device: vi.fn().mockResolvedValueOnce({ ...after, message: 'Name saved. Only this PC shows it.' })
        .mockResolvedValueOnce({ ...v, message: 'The device shows its own name again.' }) });
    render(SyncPage, { onclose: vi.fn() });
    const row = await screen.findByRole('group', { name: 'Windows PC' });
    expect(within(row).queryByRole('button', { name: 'Rename' })).toBeInTheDocument();
    expect(within(screen.getByRole('group', { name: 'Study PC' })).queryByRole('button', { name: 'Rename' })).toBeNull();
    await fireEvent.click(within(row).getByRole('button', { name: 'Rename' }));
    await fireEvent.input(screen.getByLabelText('Name'), { target: { value: ' Work laptop ' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(a.sync_rename_device).toHaveBeenCalledWith('d2', 'Work laptop'));
    const renamed = await screen.findByRole('group', { name: 'Work laptop' });
    await fireEvent.click(within(renamed).getByRole('button', { name: 'Rename' }));
    await fireEvent.click(screen.getByRole('button', { name: "Use the device's own name" }));
    await waitFor(() => expect(a.sync_rename_device).toHaveBeenLastCalledWith('d2', ''));
  });

  it("sets this PC's name from the Sync screen", async () => {
    const v = named([peer]);
    const a = api({ sync_view: vi.fn().mockResolvedValue(v), sync_refresh: vi.fn().mockResolvedValue(v),
      sync_set_device_name: vi.fn().mockResolvedValue({ ...named([peer], { value: 'Study PC', default: 'ILIAS-PC' }), message: 'Saved' }) });
    render(SyncPage, { onclose: vi.fn() });
    expect(await screen.findByText("This PC's name: ILIAS-PC")).toBeInTheDocument();
    const own = screen.getByText("This PC's name: ILIAS-PC").closest('.member');
    await fireEvent.click(within(own).getByRole('button', { name: 'Rename' }));
    expect(screen.getByLabelText('Name')).toHaveAttribute('placeholder', 'ILIAS-PC');
    await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Study PC' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(a.sync_set_device_name).toHaveBeenCalledWith('Study PC'));
    expect(await screen.findByText("This PC's name: Study PC")).toBeInTheDocument();
  });
});
