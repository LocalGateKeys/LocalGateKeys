import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import Overview from './Overview.svelte';
import Home from '../screens/Home.svelte';
import { UNLOCKED, fakeApi } from '../test/fakeApi.js';

afterEach(() => { delete window.pywebview; });

const OVERVIEW = { health: { score: 77, label: 'Good', weak: 1, reused: 0, no_2fa: 1 },
  reminders: [{ date: '1 Dec', label: 'Passport renewal', meta: 'in 12 days', overdue: false }],
  backup: { last_at: null, warning: '', stale: true } };
const CODE = { ref: { source: 'credential', id: 'a1', kind: 'web' }, title: 'Alpha', username: 'ann', origin: 'https://a.test',
  icon: '', code: '123456', remaining: 20, period: 30 };

describe('Collapsible overview', () => {
  it('the chevron has a name, reports aria-expanded and asks to fold', async () => {
    fakeApi();
    const ontoggle = vi.fn();
    render(Overview, { overview: OVERVIEW, ontoggle });
    const button = screen.getByRole('button', { name: 'Hide the overview' });
    expect(button).toHaveAttribute('aria-expanded', 'true');
    expect(button.tagName).toBe('BUTTON'); // keyboard reachable
    await fireEvent.click(button);
    expect(ontoggle).toHaveBeenCalledWith(true);
  });

  it('folded, it shows one summary line with the codes count and no boxes', async () => {
    fakeApi({ codes_list: vi.fn().mockResolvedValue({ ok: true, codes: [CODE, { ...CODE, ref: { ...CODE.ref, id: 'b2' } }] }) });
    const ontoggle = vi.fn();
    render(Overview, { overview: OVERVIEW, collapsed: true, ontoggle });
    expect(await screen.findByText('Password health 77 · Coming up 1 · No backup yet · 2FA codes 2')).toBeInTheDocument();
    expect(screen.queryByText('Backup & recovery')).toBeNull();
    const button = screen.getByRole('button', { name: 'Show the overview' });
    expect(button).toHaveAttribute('aria-expanded', 'false');
    await fireEvent.click(button);
    expect(ontoggle).toHaveBeenCalledWith(false);
  });

  it('on Home, folding hides the codes grid and is saved through the bridge', async () => {
    const api = fakeApi({
      codes_list: vi.fn().mockResolvedValue({ ok: true, codes: [CODE] }),
      overview_collapsed_set: vi.fn().mockResolvedValue({ ok: true, collapsed: true }),
    });
    render(Home, { vault: UNLOCKED });
    expect(await screen.findByRole('region', { name: '2FA codes' })).toBeInTheDocument();
    await fireEvent.click(await screen.findByRole('button', { name: 'Hide the overview' }));
    expect(api.overview_collapsed_set).toHaveBeenCalledWith(true);
    await waitFor(() => expect(screen.queryByRole('region', { name: '2FA codes' })).toBeNull());
    expect(screen.queryByText('Backup & recovery')).toBeNull();
    expect(screen.getByRole('button', { name: 'Show the overview' })).toBeInTheDocument();
  });

  it('on Home, a remembered folded overview starts folded; the default is expanded', async () => {
    fakeApi({ overview_get: vi.fn().mockResolvedValue({ ok: true, ...OVERVIEW, collapsed: true }) });
    render(Home, { vault: UNLOCKED });
    expect(await screen.findByRole('button', { name: 'Show the overview' })).toBeInTheDocument();
    expect(screen.queryByText('Backup & recovery')).toBeNull();
  });

  it('on Home, the overview is expanded by default', async () => {
    fakeApi();
    render(Home, { vault: UNLOCKED });
    expect(await screen.findByRole('button', { name: 'Hide the overview' })).toBeInTheDocument();
    expect(screen.getByText('Backup & recovery')).toBeInTheDocument();
  });
});
