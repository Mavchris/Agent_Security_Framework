import { describe, expect, it } from 'vitest';
import { fmt, frDate, pct, pctValue } from './format';

describe('format', () => {
  it('groups thousands the French way', () => {
    expect(fmt(4025).replace(/\s/g, ' ')).toBe('4 025');
  });
  it('gives a whole percentage, and a dash for an empty whole', () => {
    expect(pct(3028, 3595).replace(/\s/g, ' ')).toBe('84 %');
    expect(pct(1, 0)).toBe('–');
    expect(pctValue(3028, 3595)).toBe('84');
    expect(pctValue(1, 0)).toBe('–');
  });
  it('writes a French date and keeps what it cannot read', () => {
    expect(frDate('2026-12-13T18:36:00')).toMatch(/13 déc\.? 2026/);
    expect(frDate('pas une date')).toBe('pas une date');
  });
});
