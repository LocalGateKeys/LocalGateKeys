import { expect, it } from 'vitest';
import { setMessages, t } from './i18n.svelte.js';

it('leaves inherited names such as {constructor} visible', () => {
  setMessages('en', { a: 'x {constructor} {toString} {name}' });
  expect(t('a', { name: 'Ann' })).toBe('x {constructor} {toString} Ann');
});
