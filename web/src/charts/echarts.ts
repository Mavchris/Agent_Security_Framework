/**
 * ECharts (Apache-2.0) with only the modules this front uses, SVG renderer.
 * A chart type or component not registered here fails loudly in tests
 * (src/charts/options.test.ts renders every option server-side).
 */
import * as echarts from 'echarts/core';
import { BarChart, PieChart, ScatterChart } from 'echarts/charts';
import { GridComponent, TooltipComponent } from 'echarts/components';
import { SVGRenderer } from 'echarts/renderers';

echarts.use([BarChart, PieChart, ScatterChart, GridComponent, TooltipComponent, SVGRenderer]);

export { echarts };
export type { EChartsCoreOption } from 'echarts/core';
