import { describe, expect, it } from 'vitest';
import { cleanTitle, fmt, frDate, pct, pctValue, published, safeUrl, productName } from './format';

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

  it('writes a publication date at its precision', () => {
    expect(published('2026-10-13', 'day')).toMatch(/13 oct\.? 2026/);
    expect(published('2026-03-01', 'month')).toBe('mars 2026');
    expect(published('2025-01-01', 'year')).toBe('2025');
    expect(published(null, null)).toBe('inconnue');
  });

  it('does not repeat the identifier the sources put before a title', () => {
    expect(cleanTitle('CVE-2026-110206: Roo Code through 3.54.0')).toBe('Roo Code through 3.54.0');
    expect(cleanTitle('GHSA-796m-2973-wc5q: OpenClaw has exec')).toBe('OpenClaw has exec');
    expect(cleanTitle('Prompt injection survey')).toBe('Prompt injection survey');
  });

  it('follows only http(s) links from the data', () => {
    expect(safeUrl('https://nvd.nist.gov/vuln/detail/CVE-2026-1')).toBe('https://nvd.nist.gov/vuln/detail/CVE-2026-1');
    expect(safeUrl('javascript:alert(1)')).toBeNull();
    expect(safeUrl('data:text/html,x')).toBeNull();
    expect(safeUrl('/relative')).toBeNull();
    expect(safeUrl(null)).toBeNull();
  });
});

describe('productName', () => {
  it('drops the package-ecosystem prefix only', () => {
    expect(productName('PyPI/torch')).toBe('torch');
    expect(productName('npm/@anthropic-ai/claude-code')).toBe('@anthropic-ai/claude-code');
    expect(productName('vllm-project/vllm')).toBe('vllm-project/vllm');
    expect(productName('mcp_server')).toBe('mcp_server');
  });
});
