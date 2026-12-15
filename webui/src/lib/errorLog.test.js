import { describe, expect, it } from 'vitest';
import { isErrorLogText, markErrorLog } from './api.js';

describe('error log texts', () => {
  it('keeps only the most recent flagged texts', () => {
    markErrorLog('first flagged text');
    for (let n = 0; n < 60; n++) markErrorLog(`flagged text number ${n}`);
    expect(isErrorLogText('first flagged text')).toBe(false);
    expect(isErrorLogText('see: flagged text number 59')).toBe(true);
  });
});
