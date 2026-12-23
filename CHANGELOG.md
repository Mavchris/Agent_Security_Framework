# Changelog

## v2.0.0, unreleased

Draft kept up to date with each batch of the dashboard overhaul (Vague D1, part 5).
The version number, the `v2.0.0` tag and the release come once every part 5 page
is done; the documentation is rewritten just before the tag.

### Read-only data layer and API

- Default view (`core/views.py`): real, relevant, unique rows from active sources;
  each exclusion can be lifted explicitly, and every figure says which view it uses.
- Shared statistics (`core/stats.py`) behind the API, the dashboards and
  `scripts/audit_counts.py`: one source of truth, tested against each other.
- Read-only `/v1` routes, local by default: overview, axes, crosstab, products,
  severity, paginated catalogue, one record, collection journal.
- Catalogue: text search on identifier, title, description and product;
  publication period with checked dates (both days included); CSV download of a
  selection (`GET /v1/threats/export.csv`, at most 2,000 rows, formulas
  neutralised) and `scripts/export_catalogue.py` for a full export.
- French notes for the ATLAS map and the agent product descriptions
  (`why_fr`, `products_fr`), returned as `notes_fr` with a record.
- Product keys (`config/product_aliases.json`, `core/product_aliases.py`):
  raw names proven to be one project counted once, generic names used by
  different vendors split by vendor (`mcp_server`, `cli`, `inspector`,
  `aws-mcp-server`, `mcp server for wordpress`). AutoGPT Platform joined
  (`autogpt`, `autogpt_platform`, `autogpt-platform-beta`: same repository and
  platform releases), AutoGPT Classic kept apart. 829 raw names give 775
  distinct products. The database keeps the raw name. The overview tile,
  `/v1/products` and the catalogue's product filter use the same keys.
- `/v1/products`: raw names with vendor and ecosystem for each product, a
  `display` name without the package-ecosystem prefix (kept only when two
  products would read the same; none do today), `product` (one product in
  full), at most 50 exclusions.
- Catalogue rows carry a `summary` (start of the description, Markdown removed,
  cut on a whole word); a record gives `product_key` and `product_ecosystem`.

### Front (React, `web/`)

- Overview page: tiles, nature of threats, OWASP LLM, CWE families, agent risks,
  content by item type, sources; attributions; small-screen menu.
- Catalogue page: filters kept in the URL, quick filters, advanced filters
  (period, confidence per axis, marker), detailed card explaining the three axes
  with French reasons and a technical detail, linked duplicates, CSV export.
- Catalogue: "Type de faille" column, a clean summary instead
  of truncated NVD titles, short default labels, "Lire la suite" on long
  descriptions, item type in the singular in the card, raw name and ecosystem of
  the product; on small screens, filters folded behind one button with their
  count and the card full screen (Escape closes it).
- Products page: distinct products, share of the first,
  ranking chart and table, raw names of a product with ecosystem and vendor,
  exclusion of a product with a visible banner (kept in the URL), link to the
  catalogue filtered on that product.
- Product names shown without their package-ecosystem prefix in the Catalogue
  and the Products page (`pypi/torch` -> `torch`); the card keeps the raw name
  and the ecosystem.
- The catalogue card grows with its content (no inner scrolling, nothing cut
  off); the product card is wider, aligned at the top, without words broken
  in the middle; the card's link to the Products page uses the theme colour.
- Gravité et exploitation page (/gravite): severity split by
  its source (published CVSS, CVSS computed from the vector, vendor, estimated,
  not applicable, unknown; every source listed, even when empty), no average
  anywhere; other item types counted apart; the KEV vulnerabilities with
  product, date added and ransomware use, each opening its card (kept in the
  URL). The overview's KEV tile leads to the page. `/v1/severity` gives
  `sources`, `other_item_types` and the KEV `items`. Severities use one blue
  from light to dark (critical darkest), apart from the KEV red; "none" is a
  neutral grey and "unknown" a grey hatching; the ramp passes the palette
  validator (one hue, monotone lightness, lightest step 2.06:1 on white).
- Tile labels stay in one piece ("EXPLOITÉES (KEV)").
- Card descriptions: Markdown headings of the source text ("### Impact")
  become sub-headings, `**bold**` and inline code are rendered (as React
  elements, never injected HTML); no raw "###", "**" or backticks left.
- CI front job on Linux and Windows (tests, lint, typecheck, build, audit).

### Classification and collection

- Agent category (OWASP Top 10 for Agentic Applications 2026) computed at
  collection time for new rows.
- New strong agent signal, "automatic execution decided by the model"
  (commands run automatically on the model's decision, with a model, an LLM or
  a prompt injection in the text, without the word "agent"); changes 4 rows
  (NVD-CVE-2026-30304, 30306, 30308, 30310). Change made after the test
  measurement; the agent axis is not part of the published 32/40.
- `classify_asi_2026_12.py --refresh` (recompute rows already classified by the
  rules, never manual ones) and `--only <id>` (limit a run to approved rows).

### Still to come before v2.0.0

- Pages: Trois axes, Méthode et sources, then step 8
  (threat_type).
- Documentation overhaul, version number 2.0.0, tag and release.
