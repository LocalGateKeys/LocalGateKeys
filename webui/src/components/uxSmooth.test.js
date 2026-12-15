import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import Modal from './Modal.svelte';
import BackupBanner from './BackupBanner.svelte';
import PhraseInput from './PhraseInput.svelte';
import StrengthMeter from './StrengthMeter.svelte';
import PhraseReminder from './PhraseReminder.svelte';
import Unlock from '../screens/Unlock.svelte';
import { checkPhrase, checksumMatches, phraseWords } from '../lib/recoveryPhrase.js';
import { emit, fakeApi } from '../test/fakeApi.js';

afterEach(() => { delete window.pywebview; try { localStorage.clear(); } catch { /* none */ } });

describe('destructive prompts (audit H1)', () => {
  it('names the action, colours it red and keeps the focus on the safe button', async () => {
    const onanswer = vi.fn();
    render(Modal, { title: 'Delete forever?', message: 'This cannot be undone.', allowLabel: 'Delete forever',
      denyLabel: 'Keep', danger: true, onanswer });
    const del = screen.getByRole('button', { name: 'Delete forever' });
    expect(del).toHaveClass('destructive');
    await waitFor(() => expect(screen.getByRole('button', { name: 'Keep' })).toHaveFocus());
    expect(screen.queryByRole('button', { name: 'Allow' })).toBeNull();
    await fireEvent.click(del);
    expect(onanswer).toHaveBeenCalledWith(true);
  });

  it('keeps Allow and Deny when no labels are given', () => {
    render(Modal, { title: 'Allow?', onanswer: vi.fn() });
    expect(screen.getByRole('button', { name: 'Allow' })).toHaveClass('primary');
    expect(screen.getByRole('button', { name: 'Deny' })).toBeInTheDocument();
  });
});

describe('backup banner (audit H5)', () => {
  const ATTENTION = { kind: 'paused', message: 'Scheduled backups are paused.',
    action: { label: 'Fix now', route: 'settings', params: { section: 'backups' } } };

  it('shows one sentence and a Fix now button that opens the backup settings', async () => {
    fakeApi({ backup_attention: vi.fn().mockResolvedValue({ ok: true, attention: ATTENTION }) });
    const onroute = vi.fn();
    render(BackupBanner, { onroute });
    const banner = await screen.findByRole('alert', { name: 'Backup problem' });
    expect(banner).toHaveTextContent('Scheduled backups are paused.');
    await fireEvent.click(screen.getByRole('button', { name: 'Fix now' }));
    expect(onroute).toHaveBeenCalledWith('settings', { section: 'backups' });
  });

  it('stays hidden when backups are fine and reappears on a backup.attention event', async () => {
    const api = fakeApi({ backup_attention: vi.fn().mockResolvedValue({ ok: true, attention: null }) });
    render(BackupBanner, { onroute: vi.fn() });
    await waitFor(() => expect(api.backup_attention).toHaveBeenCalled());
    expect(screen.queryByRole('alert')).toBeNull();
    api.backup_attention.mockResolvedValue({ ok: true, attention: ATTENTION });
    emit('backup.attention', {});
    expect(await screen.findByRole('alert', { name: 'Backup problem' })).toBeInTheDocument();
  });
});

describe('recovery phrase entry (audit H3)', () => {
  it('reads words through spaces, line breaks, capitals and numbering', () => {
    expect(phraseWords(' 1. Abandon,\n2) ABILITY  able ')).toEqual(['abandon', 'ability', 'able']);
    expect(checkPhrase('abandon zzz able').unknown).toEqual([{ position: 2, word: 'zzz' }]);
  });

  it('checks the built-in checksum', async () => {
    expect(await checksumMatches([...Array(23).fill('abandon'), 'art'])).not.toBe(false);
    expect(await checksumMatches(Array(24).fill('abandon'))).not.toBe(true);
    expect(await checksumMatches(['abandon'])).toBe(false);
  });

  it('shows a live count, flags unknown words once typed and can hide the text', async () => {
    render(PhraseInput, { label: 'Recovery phrase' });
    const box = screen.getByLabelText('Recovery phrase');
    await fireEvent.input(box, { target: { value: 'abandon abilty' } });
    expect(screen.getByText('2 of 24 words')).toBeInTheDocument();
    expect(screen.queryByText(/Not on the recovery word list/)).toBeNull(); // still typing the last word
    await fireEvent.input(box, { target: { value: 'abandon abilty ' } });
    expect(screen.getByText(/Not on the recovery word list: word 2 \(abilty\)/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Hide' }));
    expect(box).toHaveClass('masked');
    expect(screen.getByText(/word 2 \(…\)/)).toBeInTheDocument();
  });
});

describe('master password strength (audit H4)', () => {
  it('asks Python for the estimate and shows a bar and one hint', async () => {
    const api = fakeApi({ master_password_strength: vi.fn().mockResolvedValue({ ok: true, score: 1, label: 'Weak',
      hint: 'Use at least 12 characters.' }) });
    render(StrengthMeter, { password: 'short' });
    expect(screen.getByText(/a few random words/)).toBeInTheDocument();
    const meter = await screen.findByRole('meter', { name: 'Password strength' });
    expect(meter).toHaveAttribute('aria-valuenow', '1');
    expect(screen.getByText(/Use at least 12 characters/)).toBeInTheDocument();
    expect(api.master_password_strength).toHaveBeenCalledWith('short');
  });
});

describe('missing recovery phrase (audit H2)', () => {
  const steps = (state) => ({ ok: true, steps: [{ key: 'unlock', state: 'done' }, { key: 'phrase', state }] });

  it('reminds in the main window until a phrase exists, and can wait a week', async () => {
    fakeApi({ onboarding_state: vi.fn().mockResolvedValue(steps('todo')) });
    const onroute = vi.fn();
    render(PhraseReminder, { onroute });
    const banner = await screen.findByRole('status', { name: 'Recovery phrase missing' });
    expect(banner).toHaveTextContent('nobody can open it');
    await fireEvent.click(screen.getByRole('button', { name: 'Create recovery phrase' }));
    expect(onroute).toHaveBeenCalledWith('recovery', { initial: 'phrase' });
    await fireEvent.click(screen.getByRole('button', { name: 'Remind me later' }));
    expect(screen.queryByRole('status', { name: 'Recovery phrase missing' })).toBeNull();
  });

  it('stays hidden once the phrase step is done', async () => {
    const api = fakeApi({ onboarding_state: vi.fn().mockResolvedValue(steps('done')) });
    render(PhraseReminder, { onroute: vi.fn() });
    await waitFor(() => expect(api.onboarding_state).toHaveBeenCalled());
    expect(screen.queryByRole('status', { name: 'Recovery phrase missing' })).toBeNull();
  });

  const LOCKED = { ok: true, state: 'locked', profile: { id: 'p1', name: 'Alex', color: '#2b6fe0' }, vault_exists: true,
    autolock_seconds: 300 };

  it('tells a user without a phrase what they can still try', async () => {
    fakeApi();
    render(Unlock, { vault: { ...LOCKED, recovery_phrase: false } });
    expect(screen.queryByRole('button', { name: 'Forgot it? Use recovery phrase' })).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'Forgot your master password?' }));
    const note = screen.getByRole('note');
    expect(note).toHaveTextContent('cannot be reset');
    expect(note).toHaveTextContent('Check Caps Lock');
    expect(screen.queryByLabelText('Master password')).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'Back to unlock' }));
    expect(screen.getByLabelText('Master password')).toBeInTheDocument();
  });

  it('puts Windows Hello before the password field (audit L1)', () => {
    fakeApi();
    render(Unlock, { vault: { ...LOCKED, hello: true, hello_auto: false } });
    const hello = screen.getByRole('button', { name: 'Unlock with Windows Hello' });
    const field = screen.getByLabelText('Master password');
    expect(hello.compareDocumentPosition(field) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.getByText('or use your master password')).toBeInTheDocument();
  });
});
