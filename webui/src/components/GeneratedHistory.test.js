import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import GeneratedHistory from './GeneratedHistory.svelte';
import Generator from './Generator.svelte';
import { emit, fakeApi } from '../test/fakeApi.js';

const NOW = Math.round(Date.now() / 1000);
const ROWS = [
  { id: 'aaaaaaaaaaaaaaaa', created_at: NOW - 120, origin: 'https://shop.example' },
  { id: 'bbbbbbbbbbbbbbbb', created_at: NOW - 7200, label: 'Router admin' },
  { id: 'cccccccccccccccc', created_at: NOW - 3 * 86400 },
];
const SECRET = 'qT7#vLm2!pZx9Rw4kB';

afterEach(() => { vi.restoreAllMocks(); delete window.pywebview; });

function install(overrides = {}) {
  const api = {
    generator_history: vi.fn().mockResolvedValue({ ok: true, entries: ROWS }),
    generator_history_reveal: vi.fn().mockResolvedValue({ ok: true, value: SECRET }),
    generator_history_copy: vi.fn().mockResolvedValue({ ok: true, message: 'Copied.', clear_seconds: 30 }),
    generator_history_delete: vi.fn().mockResolvedValue({ ok: true }),
    generator_history_clear: vi.fn().mockResolvedValue({ ok: true }),
    ...overrides,
  };
  window.pywebview = { api };
  return api;
}

describe('recently generated', () => {
  it('lists masked rows newest first with the site and never shows a value', async () => {
    install();
    const { container } = render(GeneratedHistory);
    expect(await screen.findByRole('heading', { name: 'Recently generated' })).toBeInTheDocument();
    const items = screen.getAllByRole('listitem');
    expect(items).toHaveLength(3);
    expect(items[0].textContent).toContain('For shop.example');
    expect(items[1].textContent).toContain('Router admin');
    expect(items[2].textContent).toContain('No site');
    expect(container.textContent).not.toContain(SECRET);
    expect(container.querySelectorAll('.masked')).toHaveLength(3);
    expect(screen.getByText(/kept only on this device/)).toBeInTheDocument();
  });

  it('gives every button the site and keeps the value out of the accessibility labels', async () => {
    install();
    const { container } = render(GeneratedHistory);
    expect(await screen.findByRole('button', { name: 'Copy password for shop.example' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Show password for Router admin' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Delete password for No site' })).toBeInTheDocument();
    expect(screen.getAllByText(/^Generated password for shop\.example, .*\. Hidden\.$/)).toHaveLength(1);
    await fireEvent.click(screen.getByRole('button', { name: 'Show password for shop.example' }));
    await waitFor(() => expect(container.textContent).toContain(SECRET));
    const value = screen.getByText(SECRET);
    expect(value.getAttribute('aria-hidden')).toBe('true');
    const live = container.querySelector('[aria-live="polite"]');
    expect(live.textContent).toBe('Password shown');
    for (const el of container.querySelectorAll('[aria-label]')) expect(el.getAttribute('aria-label')).not.toContain(SECRET);
    await fireEvent.click(screen.getByRole('button', { name: 'Hide password for shop.example' }));
    expect(container.textContent).not.toContain(SECRET);
  });

  it('drops shown values when the vault locks', async () => {
    install();
    const { container } = render(GeneratedHistory);
    await fireEvent.click(await screen.findByRole('button', { name: 'Show password for shop.example' }));
    await waitFor(() => expect(container.textContent).toContain(SECRET));
    emit('vault.locked', {});
    await waitFor(() => expect(container.textContent).not.toContain(SECRET));
  });

  it('copies, deletes and clears all after a confirm', async () => {
    const api = install();
    const oncopied = vi.fn();
    render(GeneratedHistory, { oncopied });
    await fireEvent.click(await screen.findByRole('button', { name: 'Copy password for shop.example' }));
    await waitFor(() => expect(api.generator_history_copy).toHaveBeenCalledWith('aaaaaaaaaaaaaaaa'));
    expect(oncopied).toHaveBeenCalledWith(30);
    await fireEvent.click(screen.getByRole('button', { name: 'Delete password for Router admin' }));
    await waitFor(() => expect(api.generator_history_delete).toHaveBeenCalledWith('bbbbbbbbbbbbbbbb'));
    await fireEvent.click(screen.getByRole('button', { name: 'Clear all' }));
    expect(await screen.findByText('Delete all recently generated passwords?')).toBeInTheDocument();
    expect(api.generator_history_clear).not.toHaveBeenCalled();
    const buttons = screen.getAllByRole('button', { name: 'Clear all' });
    await fireEvent.click(buttons[buttons.length - 1]);
    await waitFor(() => expect(api.generator_history_clear).toHaveBeenCalled());
  });

  it('is hidden entirely when empty or locked', async () => {
    install({ generator_history: vi.fn().mockResolvedValue({ ok: false, error: { code: 'locked', message: 'x' } }) });
    render(GeneratedHistory);
    await waitFor(() => expect(window.pywebview.api.generator_history).toHaveBeenCalled());
    expect(screen.queryByRole('heading', { name: 'Recently generated' })).toBeNull();
  });

  it('the generator refreshes the list after a copy', async () => {
    const api = fakeApi({ generator_history: vi.fn().mockResolvedValue({ ok: true, entries: [] }) });
    render(Generator, { onclose: vi.fn() });
    await waitFor(() => expect(api.generator_history).toHaveBeenCalledTimes(1));
    await fireEvent.click(await screen.findByRole('button', { name: 'Copy' }));
    await waitFor(() => expect(api.generator_history).toHaveBeenCalledTimes(2));
  });
});
