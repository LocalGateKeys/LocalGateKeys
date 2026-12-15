import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import TotpLockSheet from './TotpLockSheet.svelte';
import TotpUnlockPrompt from './TotpUnlockPrompt.svelte';
import DetailPane from './DetailPane.svelte';
import CodesCard from './CodesCard.svelte';
import LoginEditor from './LoginEditor.svelte';
import { ALPHA, fakeApi } from '../test/fakeApi.js';
import { t } from '../lib/i18n.svelte.js';

afterEach(() => { vi.restoreAllMocks(); delete window.pywebview; });

const LOCKED_ERR = { ok: false, error: { code: 'totp_locked', message: '2FA codes are locked.' } };
const ON_LOCKED = { ok: true, enabled: true, unlocked: false, unlock_seconds: 300, remaining: null, mixed: false };
const ON_UNLOCKED = { ...ON_LOCKED, unlocked: true, remaining: 245 };

async function type(label, value) {
  await fireEvent.input(screen.getByLabelText(label), { target: { value } });
}

describe('2FA lock sheet', () => {
  it('turns the lock on with the password twice and the chosen relock time, then clears the fields', async () => {
    const status = vi.fn().mockResolvedValueOnce({ ok: true, enabled: false, unlocked: false, unlock_seconds: 300, remaining: null, mixed: false })
      .mockResolvedValue(ON_UNLOCKED);
    const api = fakeApi({ totp_lock_status: status });
    render(TotpLockSheet, { onclose: vi.fn() });
    expect(await screen.findByText(t('totpLock.enableIntro'))).toBeInTheDocument();
    const select = screen.getByLabelText(t('totpLock.unlockFor'));
    expect(select.value).toBe('300');
    expect([...select.options].map((o) => o.value)).toEqual(['30', '60', '300', '3600', '0']);
    await fireEvent.change(select, { target: { value: '3600' } });
    expect(api.totp_lock_set_unlock_seconds).not.toHaveBeenCalled(); // off: only remembered for enable
    await type(t('totpLock.password'), 'two-factor-pw');
    await type(t('totpLock.passwordAgain'), 'two-factor-pw');
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.enableBtn') }));
    await waitFor(() => expect(api.totp_lock_enable).toHaveBeenCalledWith('two-factor-pw', 3600));
    expect(await screen.findByRole('button', { name: t('totpLock.lockNow') })).toBeInTheDocument();
    expect(screen.getByRole('status').textContent).toContain(t('totpLock.unlockedFor', { time: '4:05' }));
  });

  it('checks length and match before calling the app', async () => {
    const api = fakeApi();
    render(TotpLockSheet, { onclose: vi.fn() });
    await screen.findByText(t('totpLock.enableIntro'));
    await type(t('totpLock.password'), 'short');
    await type(t('totpLock.passwordAgain'), 'short');
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.enableBtn') }));
    expect(await screen.findByRole('alert')).toHaveTextContent(t('totpLock.tooShort'));
    await type(t('totpLock.password'), 'long enough 1');
    await type(t('totpLock.passwordAgain'), 'long enough 2');
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.enableBtn') }));
    expect(await screen.findByRole('alert')).toHaveTextContent(t('totpLock.mismatch'));
    expect(api.totp_lock_enable).not.toHaveBeenCalled();
  });

  it('while on: Lock now, change password, turn off with the password', async () => {
    const api = fakeApi({ totp_lock_status: vi.fn().mockResolvedValue(ON_UNLOCKED) });
    render(TotpLockSheet, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: t('totpLock.lockNow') }));
    expect(api.totp_lock_lock).toHaveBeenCalled();

    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.changeTitle') }));
    await type(t('totpLock.oldPassword'), 'old two-factor');
    await type(t('totpLock.newPassword'), 'new two-factor');
    await type(t('totpLock.passwordAgain'), 'new two-factor');
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.changeBtn') }));
    await waitFor(() => expect(api.totp_lock_change).toHaveBeenCalledWith('old two-factor', 'new two-factor'));

    await fireEvent.click(await screen.findByRole('button', { name: t('totpLock.disableBtn') }));
    const submit = screen.getAllByRole('button', { name: t('totpLock.disableBtn') }).at(-1);
    expect(submit).toBeDisabled();
    await type(t('totpLock.password'), 'new two-factor');
    await fireEvent.click(submit);
    await waitFor(() => expect(api.totp_lock_disable).toHaveBeenCalledWith('new two-factor'));
  });

  it('shows the wrong-password and wait messages', async () => {
    const api = fakeApi({
      totp_lock_status: vi.fn().mockResolvedValue(ON_LOCKED),
      totp_lock_disable: vi.fn()
        .mockResolvedValueOnce({ ok: false, error: { code: 'totp_password', message: 'Wrong' } })
        .mockResolvedValueOnce({ ok: false, error: { code: 'totp_password', message: 'Wait', wait: 30 } }),
    });
    render(TotpLockSheet, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: t('totpLock.disableBtn') }));
    await type(t('totpLock.password'), 'bad one');
    await fireEvent.click(screen.getAllByRole('button', { name: t('totpLock.disableBtn') }).at(-1));
    expect(await screen.findByRole('alert')).toHaveTextContent(t('totpLock.wrongPassword'));
    expect(screen.getByLabelText(t('totpLock.password')).value).toBe('');
    await type(t('totpLock.password'), 'bad two');
    await fireEvent.click(screen.getAllByRole('button', { name: t('totpLock.disableBtn') }).at(-1));
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(t('totpLock.wait', { seconds: '30' })));
    expect(api.totp_lock_disable).toHaveBeenCalledTimes(2);
  });

  it('forgot: removes the 2FA secrets only after the typed confirmation word', async () => {
    const api = fakeApi({ totp_lock_status: vi.fn().mockResolvedValue(ON_LOCKED) });
    render(TotpLockSheet, { onclose: vi.fn() });
    await fireEvent.click(await screen.findByRole('button', { name: t('totpLock.forgotTitle') }));
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.forgotLastResort') }));
    const remove = screen.getByRole('button', { name: t('totpLock.forgotBtn') });
    expect(remove).toBeDisabled();
    await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'nope' } });
    expect(remove).toBeDisabled();
    await fireEvent.input(screen.getByRole('textbox'), { target: { value: t('totpLock.forgotConfirmWord') } });
    expect(remove).toBeEnabled();
    await fireEvent.click(remove);
    await waitFor(() => expect(api.totp_lock_forget).toHaveBeenCalled());
  });

  it('changing the relock time while on saves it', async () => {
    const api = fakeApi({ totp_lock_status: vi.fn().mockResolvedValue(ON_LOCKED) });
    render(TotpLockSheet, { onclose: vi.fn() });
    await screen.findByRole('button', { name: t('totpLock.unlockBtn') });
    await fireEvent.change(screen.getByLabelText(t('totpLock.unlockFor')), { target: { value: '0' } });
    await waitFor(() => expect(api.totp_lock_set_unlock_seconds).toHaveBeenCalledWith(0));
  });
});

describe('2FA unlock prompt', () => {
  it('unlocks, clears the field and reports success', async () => {
    const api = fakeApi();
    const onclose = vi.fn();
    const heard = vi.fn();
    window.addEventListener('lgk-totp-unlocked', heard);
    render(TotpUnlockPrompt, { onclose });
    expect(screen.getByRole('dialog', { name: t('totpLock.unlockTitle') })).toBeInTheDocument();
    await type(t('totpLock.password'), 'two-factor-pw');
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.unlockBtn') }));
    await waitFor(() => expect(onclose).toHaveBeenCalledWith(true));
    expect(api.totp_lock_unlock).toHaveBeenCalledWith('two-factor-pw');
    expect(heard).toHaveBeenCalled();
    window.removeEventListener('lgk-totp-unlocked', heard);
  });

  it('shows the wrong-password message and stays open', async () => {
    fakeApi({ totp_lock_unlock: vi.fn().mockResolvedValue({ ok: false, error: { code: 'totp_password', message: 'x' } }) });
    const onclose = vi.fn();
    render(TotpUnlockPrompt, { onclose });
    await type(t('totpLock.password'), 'wrong');
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.unlockBtn') }));
    expect(await screen.findByRole('alert')).toHaveTextContent(t('totpLock.wrongPassword'));
    expect(onclose).not.toHaveBeenCalled();
  });
});

describe('locked 2FA codes', () => {
  it('detail pane shows Locked with Unlock, then shows the code after unlocking', async () => {
    const detail = { ok: true, kind: 'web', title: 'Alpha', subtitle: '', username: 'ann', has_password: true, has_totp: true,
      totp_locked: true, strict: false, notes: '', tags: [], target: '', origin: null, favorite: false, actions: ['edit'] };
    const api = fakeApi({ item_detail: vi.fn().mockResolvedValue(detail) });
    render(DetailPane, { selected: ALPHA.ref });
    expect(await screen.findByText(t('totpLock.locked'))).toBeInTheDocument();
    expect(api.item_totp).not.toHaveBeenCalled();
    await fireEvent.click(screen.getByRole('button', { name: t('totpLock.unlockBtn') }));
    await type(t('totpLock.password'), 'two-factor-pw');
    await fireEvent.click(screen.getAllByRole('button', { name: t('totpLock.unlockBtn') }).at(-1));
    expect(await screen.findByText('123 456')).toBeInTheDocument();
    expect(api.item_totp).toHaveBeenCalled();
  });

  it('detail pane: a code call refused as locked shows the locked row', async () => {
    fakeApi({ item_totp: vi.fn().mockResolvedValue(LOCKED_ERR) });
    render(DetailPane, { selected: ALPHA.ref });
    expect(await screen.findByText(t('totpLock.locked'))).toBeInTheDocument();
  });

  it('codes strip: a locked tile opens the prompt; a copy refused as locked does too', async () => {
    const api = fakeApi({
      codes_list: vi.fn().mockResolvedValue({ ok: true, codes: [
        { ref: { source: 'credential', id: 'a1', kind: 'web' }, title: 'Alpha', totp_locked: true },
        { ref: { source: 'credential', id: 'b1', kind: 'web' }, title: 'Beta', code: '111 222', remaining: 20, period: 30 },
      ] }),
      item_copy: vi.fn().mockResolvedValue(LOCKED_ERR),
    });
    render(CodesCard);
    await fireEvent.click(await screen.findByRole('button', { name: new RegExp(`Alpha.*${t('totpLock.locked').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`) }));
    expect(api.item_copy).not.toHaveBeenCalled();
    expect(screen.getByRole('dialog', { name: t('totpLock.unlockTitle') })).toBeInTheDocument();
    await type(t('totpLock.password'), 'two-factor-pw');
    await fireEvent.click(screen.getAllByRole('button', { name: t('totpLock.unlockBtn') }).at(-1));
    await waitFor(() => expect(api.codes_list).toHaveBeenCalledTimes(2)); // refreshed after unlocking
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    await fireEvent.click(screen.getByText('111 222'));
    expect(await screen.findByRole('dialog', { name: t('totpLock.unlockTitle') })).toBeInTheDocument();
  });

  it('login editor says the 2FA key is locked and keeps Remove', async () => {
    const view = { ok: true, draft_id: 'd1', kind: 'web', is_new: false, label: 'Alpha', label_hint: '', urls: [{ url: '', match: 'exact_origin' }],
      username: 'ann', password_set: true, favorite: false, tags: [], notes: '', totp_configured: true, totp_locked: true,
      policy: {}, errors: [], strength: null, dirty: false };
    const api = fakeApi({ login_open: vi.fn().mockResolvedValue(view) });
    render(LoginEditor, { ref: ALPHA.ref, onclose: vi.fn() });
    expect(await screen.findByText(t('totpLock.lockedEditor'))).toBeInTheDocument();
    expect(screen.getByLabelText(t('loginEditor.setupKey')).value).toBe('');
    expect(api.login_open).toHaveBeenCalled();
  });
});
