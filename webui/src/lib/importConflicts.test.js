import { describe, expect, it } from 'vitest';
import { joinSources, nextGroup, optionLine, siteInitial, siteName } from './importConflicts.js';
import en from '../../../src/localvault/assets/i18n/en.json';

const t = (key, params = {}) => en[key].replace(/\{(\w+)\}/g, (_, name) => String(params[name]));
const formatDate = (date) => date.toISOString().slice(0, 10);

describe('import conflicts wording', () => {
  it('joins sources the way the spec says', () => {
    expect(joinSources([], t)).toBe('');
    expect(joinSources(['Your vault'], t)).toBe('Your vault');
    expect(joinSources(['Your vault', 'Bitwarden'], t)).toBe('Your vault and Bitwarden');
    expect(joinSources(['A', 'B', 'C'], t)).toBe('A, B and C');
  });

  it('writes the option line with or without a date', () => {
    expect(optionLine({ sources: ['Bitwarden'], date: 1767225600 }, t, formatDate)).toBe('Bitwarden · changed 2026-01-01');
    expect(optionLine({ sources: ['Chrome'], date: null }, t, formatDate)).toBe('Chrome · no date in export');
  });

  it('names the site and its initial', () => {
    expect(siteName({ origin: 'https://www.example.com' })).toBe('www.example.com');
    expect(siteInitial({ origin: 'https://www.example.com' })).toBe('E');
    expect(siteName({ origin: 'not a url' })).toBe('not a url');
  });

  it('moves on to the next undecided group', () => {
    const groups = [{ id: 'g1', decided: true }, { id: 'g2', decided: false }, { id: 'g3', decided: true }];
    expect(nextGroup(groups, 'g1')).toBe('g2');
    expect(nextGroup(groups, 'g3')).toBe('g2');
    expect(nextGroup([{ id: 'g1', decided: true }], 'g1')).toBe('g1');
    expect(nextGroup([], 'g1')).toBe(null);
  });
});
