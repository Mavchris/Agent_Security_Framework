import { useEffect, useRef, useState } from 'react';
import { echarts, type EChartsCoreOption } from './echarts';

interface Props {
  /** The option, or a function of the chart's width (labels that must not overlap on a phone). */
  option: EChartsCoreOption | ((width: number) => EChartsCoreOption);
  height: number;
  /** What the chart shows, for screen readers (the table view has the figures). */
  ariaLabel: string;
}

/** Thin React wrapper: one ECharts instance per element, SVG, resized with its box. */
export function EChart({ option, height, ariaLabel }: Props) {
  const ref = useRef<HTMLDivElement>(null);
  const chart = useRef<ReturnType<typeof echarts.init> | null>(null);
  const [width, setWidth] = useState(0);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const instance = echarts.init(el, undefined, { renderer: 'svg' });
    chart.current = instance;
    setWidth(el.clientWidth);
    const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(() => {
      instance.resize();
      setWidth(el.clientWidth);
    });
    observer?.observe(el);
    return () => {
      observer?.disconnect();
      instance.dispose();
      chart.current = null;
    };
  }, []);

  useEffect(() => {
    if (!chart.current || !width) return;
    chart.current.setOption(typeof option === 'function' ? option(width) : option, { notMerge: true });
  }, [option, width]);

  return <div ref={ref} role="img" aria-label={ariaLabel} style={{ width: '100%', height }} />;
}
