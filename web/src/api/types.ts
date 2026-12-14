/** Shapes of the read-only /v1 API (api/v1.py, core/stats.py). */

export interface ViewInfo {
  default: boolean;
  included: string[];
  excluded: string[];
}

export interface Count {
  value: string;
  count: number;
}

export interface CollectionRun {
  finished_at: string | null;
  started_at: string;
  status: string;
}

export interface Overview {
  view: ViewInfo;
  tiles: {
    total: number;
    vulnerabilities: number;
    vulnerabilities_classic: number;
    vulnerabilities_ai_specific: number;
    vulnerabilities_ai_unclassified: number;
    vulnerabilities_kev: number;
    distinct_products: number;
    last_collection: { last_success: CollectionRun | null; last_run: CollectionRun | null };
  };
  agents: {
    linked: number;
    agent_specific: number;
    classic: number;
    undetermined: number;
    by_item_type: Record<string, number>;
  };
  by_source: Count[];
  by_item_type: Count[];
}

export interface Axis {
  total: number;
  categories: Count[];
  out_of_category: Count[];
  low_confidence_share: number;
}

export interface Axes {
  view: ViewInfo;
  item_type: string | null;
  weakness: Axis;
  ai: Axis;
  asi: Axis;
}

export interface Products {
  vulnerabilities: number;
  distinct_products: number;
  top: { product: string; count: number; product_sources: string[] }[];
}
