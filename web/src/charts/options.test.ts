// @vitest-environment node
import { afterEach, describe, expect, it, vi } from 'vitest';
import { echarts, type EChartsCoreOption } from './echarts';
import { MIN_COLUMN_WIDTH, columnsOption, donutOption, hbarOption, lollipopOption, stackedBarOption, type Datum } from './options';
import { ASI_LABELS, ASI_SHORT, LLM_LABELS, LLM_SHORT, WEAKNESS_LABELS, WEAKNESS_SHORT } from '../lib/labels';

const rows: Datum[] = [
  { key: 'a', label: 'Contrôle d’accès', value: 636, color: '#B6BFCC' },
  { key: 'b', label: 'SSRF', value: 342, color: '#257DE0' },
];

/** Server-side SVG render: fails if a chart type or component is not registered in ./echarts. */
function render(option: EChartsCoreOption): string {
  const chart = echarts.init(null, undefined, { renderer: 'svg', ssr: true, width: 480, height: 240 });
  chart.setOption(option);
  const svg = chart.renderToSVGString();
  chart.dispose();
  return svg;
}

describe('every chart renders as SVG with the modules imported', () => {
  const warn = vi.spyOn(console, 'warn');
  const error = vi.spyOn(console, 'error');
  afterEach(() => {
    expect(warn).not.toHaveBeenCalled();
    expect(error).not.toHaveBeenCalled();
  });

  it.each([
    ['donut', donutOption(rows)],
    ['horizontal bars', hbarOption(rows, '#257DE0', 978)],
    ['lollipops', lollipopOption(rows, '#F47230', 978)],
    ['columns', columnsOption(rows, '#334155', 978)],
    ['columns, narrow', columnsOption(rows, '#334155', 978, 300)],
    ['stacked bar', stackedBarOption(rows)],
  ])('%s', (_name, option) => {
    const svg = render(option);
    expect(svg.startsWith('<svg')).toBe(true);
    expect(svg).toContain('<path');
  });

  it('writes the values as labels (French grouping)', () => {
    const svg = render(hbarOption(rows, '#257DE0', 978));
    expect(svg).toMatch(/636/);
    expect(svg).toMatch(/342/);
  });
});

describe('options carry the figures they are given', () => {
  describe('bars with names (LLM, ASI)', () => {
    const named = (labels: Record<string, string>, short: Record<string, string>): Datum[] =>
      Object.keys(labels).map((k, i) => ({ key: k, label: `${k} ${labels[k]}`, short: `${k} ${short[k]}`, value: 10 - i }));
    type Axis = { data: string[]; axisLabel: { overflow?: string; width?: number; formatter: (v: string, i: number) => string } };

    it.each([
      ['LLM', hbarOption, named(LLM_LABELS, LLM_SHORT)],
      ['ASI', lollipopOption, named(ASI_LABELS, ASI_SHORT)],
    ])('%s: short wording written in full, official name kept for tooltip and table', (_n, build, rows) => {
      const y = (build(rows, '#000', 1) as { yAxis: Axis }).yAxis;
      expect(y.axisLabel.overflow).toBeUndefined();
      expect(y.axisLabel.width).toBeUndefined();
      expect(y.data).toEqual(rows.map((r) => r.label));
      rows.forEach((r, i) => expect(y.axisLabel.formatter(y.data[i]!, i)).toBe(r.short));
    });
    it.each([['LLM', LLM_LABELS, LLM_SHORT], ['ASI', ASI_LABELS, ASI_SHORT]])(
      '%s: every category has a short wording of at most 26 characters', (_n, labels, short) => {
        for (const k of Object.keys(labels)) {
          expect(short[k], k).toBeTruthy();
          expect(short[k]!.length, `${k}: ${short[k]}`).toBeLessThanOrEqual(26);
        }
      });
  });

  describe('columns', () => {
    const eight: Datum[] = Object.keys(WEAKNESS_LABELS).slice(0, 8)
      .map((k, i) => ({ key: k, label: WEAKNESS_LABELS[k]!, short: WEAKNESS_SHORT[k], value: 100 - i }));
    type Axis = { type: string; data: string[]; axisLabel?: { rotate?: number; formatter: (v: string, i: number) => string } };
    const axes = (w: number) => {
      const o = columnsOption(eight, '#000', 1, w) as { xAxis: Axis; yAxis: Axis };
      return { x: o.xAxis, y: o.yAxis };
    };

    it('straight labels under the columns when each column has room, never slanted', () => {
      for (const w of [8 + 8 * MIN_COLUMN_WIDTH, 510, 1200]) {
        const { x } = axes(w);
        expect(x.type).toBe('category');
        expect(x.axisLabel?.rotate).toBeUndefined();
      }
    });
    it('writes the short wording under a column and keeps the full label for tooltip and table', () => {
      const { x } = axes(800);
      expect(x.data[0]).toBe(WEAKNESS_LABELS.authz);
      expect(x.axisLabel?.formatter(x.data[0]!, 0)).toBe(WEAKNESS_SHORT.authz);
    });
    it('turns into horizontal bars when the card is too narrow', () => {
      for (const w of [300, 8 + 8 * MIN_COLUMN_WIDTH - 1]) {
        const { x, y } = axes(w);
        expect(x.type).toBe('value');
        expect(y.type).toBe('category');
        expect(y.data).toEqual(eight.map((r) => r.label));
        // full name on one line, not the two-line column wording
        expect(y.axisLabel?.formatter(y.data[0]!, 0)).toBe(WEAKNESS_LABELS.authz);
      }
    });
    it('every CWE family has a short wording of two short lines at most', () => {
      for (const k of Object.keys(WEAKNESS_LABELS)) {
        const lines = (WEAKNESS_SHORT[k] ?? '').split('\n');
        expect(lines.length, k).toBeLessThanOrEqual(2);
        for (const l of lines) expect(l.length, `${k}: ${l}`).toBeLessThanOrEqual(10);
      }
    });
  });
  it('donut: one slice per row, in order, with its colour', () => {
    const s = (donutOption(rows).series as { data: { name: string; value: number; itemStyle: { color: string } }[] }[])[0]!;
    expect(s.data.map((d) => [d.name, d.value, d.itemStyle.color])).toEqual([
      ['Contrôle d’accès', 636, '#B6BFCC'], ['SSRF', 342, '#257DE0']]);
  });
  it('stacked bar: one series per item type, never summed into one bar value', () => {
    const series = stackedBarOption(rows).series as { name: string; data: number[] }[];
    expect(series.map((s) => [s.name, s.data])).toEqual([['Contrôle d’accès', [636]], ['SSRF', [342]]]);
  });
});
