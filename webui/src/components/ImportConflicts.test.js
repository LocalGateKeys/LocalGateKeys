import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import ImportConflicts from './ImportConflicts.svelte';

const GROUP = {
  id: 'g1', origin: 'https://site0.test', username: 'user0', title: 'Site0', rows: [2], vault: true, places: 2,
  decision: 'pick', picked: 0, default: 0, decided: false,
  options: [
    { index: 0, masked: '••••••••rd-0', vault: true, sources: ['Your vault'], rows: [], date: 1767225600 },
    { index: 1, masked: '••••••••2345', vault: false, sources: ['Chrome'], rows: [2], date: null },
  ],
};

afterEach(() => { vi.restoreAllMocks(); delete window.pywebview; });

function install(api) {
  window.pywebview = { api };
  return api;
}

describe('import conflicts', () => {
  it('shows the card, opens the chooser and keeps the chosen password', async () => {
    const decided = { ok: true, conflicts: [{ ...GROUP, picked: 1, decided: true }], rows: [] };
    const api = install({
      import_decide_group: vi.fn().mockResolvedValue(decided),
      import_conflict_reveal: vi.fn().mockResolvedValue({ ok: true, password: 'pw-secret-0-12345' }),
    });
    const onreview = vi.fn();
    render(ImportConflicts, { handle: 'h1', groups: [GROUP], onreview });
    expect(screen.getByText('1 login has different passwords')).toBeInTheDocument();
    expect(screen.getByText('Choose which one to keep')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Review' }));
    expect(screen.getByText('Which password is current?')).toBeInTheDocument();
    expect(screen.getByText('found in 2 places', { exact: false })).toBeInTheDocument();
    expect(screen.getByText('Chrome · no date in export')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Skip' })).toBeInTheDocument(); // a vault group can be skipped
    const radios = screen.getAllByRole('radio');
    expect(radios[0].checked).toBe(true);
    await fireEvent.click(screen.getAllByRole('button', { name: 'Show' })[1]);
    expect(await screen.findByText('pw-secret-0-12345')).toBeInTheDocument();
    await fireEvent.click(radios[1]);
    await fireEvent.click(screen.getByRole('button', { name: 'Keep this one' }));
    await waitFor(() => expect(api.import_decide_group).toHaveBeenCalledWith('h1', 'g1', 'pick', 1));
    expect(onreview).toHaveBeenCalledWith(decided);
  });

  it('uses the newest for all from the card', async () => {
    const api = install({ import_use_newest: vi.fn().mockResolvedValue({ ok: true, conflicts: [GROUP] }) });
    render(ImportConflicts, { handle: 'h1', groups: [GROUP, { ...GROUP, id: 'g2', vault: false }], onreview: vi.fn() });
    expect(screen.getByText('2 logins have different passwords')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Use newest for all' }));
    await waitFor(() => expect(api.import_use_newest).toHaveBeenCalledWith('h1'));
  });

  it('shows nothing without conflicts', () => {
    const { container } = render(ImportConflicts, { handle: 'h1', groups: [] });
    expect(container.textContent.trim()).toBe('');
  });
});
