import type { EChartsCoreOption } from './echarts';
import { COLORS, FONT_MONO, FONT_SANS } from './theme';
import { fmt, pct } from '../lib/format';

/** One row of a chart and of its table view. */
export interface Datum {
  key: string;
  label: string;
  value: number;
  color?: string;
  /** Longer wording for a legend, when it differs from the label. */
  legend?: string;
  /** Short wording written on the chart (bar name, or two lines split by \n under a column); tooltip and table keep the label. */
  short?: string;
}

const tooltip = (total: number) => ({
  trigger: 'item' as const,
  confine: true,
  textStyle: { fontFamily: FONT_SANS, fontSize: 12, color: COLORS.ink },
  formatter: (p: { name: string; value: number | number[] }) => {
    const v = Array.isArray(p.value) ? (p.value[0] ?? 0) : p.value;
    return `${p.name} : <b>${fmt(v)}</b> (${pct(v, total)})`;
  },
});

const sum = (rows: Datum[]) => rows.reduce((s, r) => s + r.value, 0);

/** Ring (donut): parts of one whole. */
export function donutOption(rows: Datum[]): EChartsCoreOption {
  return {
    animation: false,
    tooltip: tooltip(sum(rows)),
    series: [{
      type: 'pie',
      radius: ['62%', '88%'],
      avoidLabelOverlap: true,
      label: { show: false },
      labelLine: { show: false },
      padAngle: 1,
      itemStyle: { borderColor: '#FFFFFF', borderWidth: 1 },
      data: rows.map((r) => ({ name: r.label, value: r.value, itemStyle: { color: r.color } })),
    }],
  };
}

const categoryAxis = {
  type: 'category' as const,
  inverse: true,
  axisLine: { show: false },
  axisTick: { show: false },
  axisLabel: { color: COLORS.ink, fontFamily: FONT_SANS, fontSize: 12 },
};

/**
 * Bar charts with names on the left: the axis keeps the full label (tooltip),
 * and writes the short wording in full - never truncated (containLabel makes room).
 */
const namedAxis = (rows: Datum[]) => ({
  ...categoryAxis,
  data: rows.map((r) => r.label),
  axisLabel: { ...categoryAxis.axisLabel, formatter: (v: string, i: number) => rows[i]?.short ?? rows[i]?.label ?? v },
});

const valueLabel = {
  show: true,
  position: 'right' as const,
  fontFamily: FONT_MONO,
  fontSize: 12,
  color: COLORS.ink,
  formatter: (p: { value: number }) => fmt(p.value),
};

/** Horizontal bars, largest first. */
export function hbarOption(rows: Datum[], color: string, total: number): EChartsCoreOption {
  return {
    animation: false,
    tooltip: tooltip(total),
    grid: { left: 8, right: 48, top: 4, bottom: 4, containLabel: true },
    xAxis: { type: 'value', show: false },
    yAxis: namedAxis(rows),
    series: [{
      type: 'bar',
      barWidth: 10,
      showBackground: true,
      backgroundStyle: { color: COLORS.track, borderRadius: [0, 4, 4, 0] },
      itemStyle: { color, borderRadius: [0, 4, 4, 0] },
      label: valueLabel,
      data: rows.map((r) => ({ name: r.label, value: r.value })),
    }],
  };
}

/** Lollipops: a thin stem and a dot per row. */
export function lollipopOption(rows: Datum[], color: string, total: number): EChartsCoreOption {
  const data = rows.map((r) => ({ name: r.label, value: r.value }));
  return {
    animation: false,
    tooltip: tooltip(total),
    grid: { left: 8, right: 48, top: 8, bottom: 8, containLabel: true },
    xAxis: { type: 'value', show: false },
    yAxis: namedAxis(rows),
    series: [
      { type: 'bar', barWidth: 2, itemStyle: { color }, data, tooltip: { show: false }, silent: true },
      {
        type: 'scatter', symbolSize: 12, data,
        itemStyle: { color, borderColor: '#FFFFFF', borderWidth: 2 },
        label: { ...valueLabel, distance: 10 },
      },
    ],
  };
}

/** Vertical columns with the value on top. */
/** Below this chart width, column labels are slanted and cut so that they never overlap. */
/** Below this width per column, straight labels no longer fit: the chart turns into horizontal bars. */
export const MIN_COLUMN_WIDTH = 48;

/**
 * Columns with straight labels on two lines under each column (as in the mockup);
 * horizontal bars when the card is too narrow for that. Labels are never slanted.
 */
export function columnsOption(rows: Datum[], color: string, total: number, width = Infinity): EChartsCoreOption {
  const slot = (width - 8) / Math.max(rows.length, 1);
  // Horizontal bars have room for the full name on one line: the two-line column wording is not used there.
  if (slot < MIN_COLUMN_WIDTH) return hbarOption(rows.map((r) => ({ ...r, short: undefined })), color, total);
  return {
    animation: false,
    tooltip: tooltip(total),
    grid: { left: 4, right: 4, top: 24, bottom: 4, containLabel: true },
    xAxis: {
      type: 'category',
      data: rows.map((r) => r.label),
      axisTick: { show: false },
      axisLine: { lineStyle: { color: '#D7DDE7' } },
      axisLabel: {
        interval: 0, color: '#3B4658', fontFamily: FONT_SANS, fontSize: 10, lineHeight: 13,
        width: Math.min(slot, 96), overflow: 'break',
        formatter: (_v: string, i: number) => rows[i]?.short ?? rows[i]?.label ?? _v,
      },
    },
    yAxis: { type: 'value', show: false },
    series: [{
      type: 'bar',
      barMaxWidth: 34,
      itemStyle: { color, borderRadius: [4, 4, 0, 0] },
      label: { ...valueLabel, position: 'top', fontSize: 11 },
      data: rows.map((r) => ({ name: r.label, value: r.value })),
    }],
  };
}

/** One horizontal bar split in parts (types of items: never added up in a tile). */
export function stackedBarOption(rows: Datum[]): EChartsCoreOption {
  const total = sum(rows);
  return {
    animation: false,
    tooltip: { ...tooltip(total), formatter: (p: { seriesName: string; value: number }) =>
      `${p.seriesName} : <b>${fmt(p.value)}</b>` },
    grid: { left: 0, right: 0, top: 0, bottom: 0 },
    xAxis: { type: 'value', show: false, max: total || 1 },
    yAxis: { type: 'category', show: false, data: [''] },
    series: rows.map((r, i) => ({
      type: 'bar',
      name: r.label,
      stack: 'all',
      barWidth: 22,
      itemStyle: {
        color: r.color,
        borderColor: '#FFFFFF',
        borderWidth: 1,
        borderRadius: [i === 0 ? 4 : 0, i === rows.length - 1 ? 4 : 0, i === rows.length - 1 ? 4 : 0, i === 0 ? 4 : 0],
      },
      data: [r.value],
    })),
  };
}
