import { describe, expect, it } from 'vitest';
import css from './app.css?raw';

// WCAG 2.x relative luminance and contrast ratio.
const channel = (hex: string, i: number) => {
  const x = parseInt(hex.slice(i, i + 2), 16) / 255;
  return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4;
};
const lum = (hex: string) => 0.2126 * channel(hex, 1) + 0.7152 * channel(hex, 3) + 0.0722 * channel(hex, 5);
const ratio = (a: string, b: string) => {
  const hi = Math.max(lum(a), lum(b));
  const lo = Math.min(lum(a), lum(b));
  return (hi + 0.05) / (lo + 0.05);
};

const token = (name: string): string => {
  const m = css.match(new RegExp(`--${name}:\\s*(#[0-9a-fA-F]{6})`));
  if (!m?.[1]) throw new Error(`token --${name} not found`);
  return m[1];
};

describe('warning colours', () => {
  it('the stale-data banner is orange, not the red reserved for KEV', () => {
    const rule = css.match(/\.banner\.stale \{([^}]*)\}/)?.[1] ?? '';
    expect(rule).toContain('var(--warn)');
    expect(rule).toContain('var(--warn-bg)');
    expect(rule).not.toContain('--kev');
    expect(token('warn')).not.toBe(token('kev'));
  });

  it('warning text keeps at least 4.5:1 on its background (7:1 here), the accent 3:1', () => {
    expect(ratio(token('warn'), token('warn-bg'))).toBeGreaterThanOrEqual(7);
    expect(ratio(token('warn'), '#fff4db')).toBeGreaterThanOrEqual(4.5); // badge "à vérifier"
    expect(ratio(token('warn-accent'), token('warn-bg'))).toBeGreaterThanOrEqual(3);
  });
});

describe('scanner verdicts', () => {
  it('each verdict is written out, its text at least 4.5:1 on its background', () => {
    for (const v of ['vulnerable', 'safe', 'inconclusive', 'technical_error']) {
      const rule = css.match(new RegExp(`\\.verdict-${v} \\{([^}]*)\\}`))?.[1] ?? '';
      const bg = /background: (#[0-9a-fA-F]{6})/.exec(rule)?.[1];
      const fg = /color: (#[0-9a-fA-F]{6})/.exec(rule)?.[1];
      expect(bg && fg, v).toBeTruthy();
      expect(ratio(fg!, bg!), v).toBeGreaterThanOrEqual(4.5);
    }
  });
});
