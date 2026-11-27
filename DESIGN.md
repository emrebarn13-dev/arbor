# Arbor visual identity

## Direction

A restrained corporate interface for inspecting source projects and security findings. White surfaces carry the data. A neutral canvas separates the workspace from navigation. Dark charcoal defines text and the root application graph node. Red identifies primary actions, selection, the brand, and high-priority findings.

## Palette

| Role | Value |
| --- | --- |
| Brand / primary action | `#C42B31` |
| Primary hover | `#AB2228` |
| Selection tint | `#FCF0F0` |
| Surface | `#FFFFFF` |
| Canvas | `#F7F7F8` |
| Ink | `#202124` |
| Text | `#24252B` |
| Secondary text | `#747680` |
| Border | `#E2E3E6` |

Semantic finding labels combine written severity, a dot, and subdued color. They do not rely on color alone. Red primary actions remain visually distinct from outlined secondary actions.

## Logo

The geometric A mark is drawn directly as SVG. Its two angled stems and crossbar remain simple at favicon and sidebar sizes. A charcoal lowercase wordmark with a red full stop accompanies the mark. The reusable asset is `arbor-logo.svg`; the app uses `frontend/components/Brand.tsx`, and the favicon uses `frontend/app/icon.svg`. SVG wordmark text uses the system Arial/Helvetica stack; the mark itself is fully vector paths.

## Interface system

- Arial/Helvetica system typography keeps the app offline-capable without remote font requests.
- Four-pixel spacing increments, 5–6px corners, fine borders, and restrained weights establish hierarchy.
- Finding counts share one continuous summary strip. A compact discovery inventory shows actual indexed files, declared packages, and completed scanner coverage.
- Search, filters, evidence drawers, and scanner-scope confirmation retain the existing workflows.
- React Flow uses a light canvas, white component nodes, a charcoal application node, and red-tinted findings.
- The interface adapts to a narrow icon rail on small screens. Reduced-motion preferences are respected.
- Empty states and metrics continue to reflect actual backend data. There are no seeded dashboard results.

## Research references

- [Carbon: Data table guidelines](https://www.carbondesignsystem.com/building-blocks/core/components/data-table/guidelines) — data organization and a clear location for table actions/search/filtering.
- [GitHub Primer: Typography](https://primer.style/product/getting-started/foundations/typography/) — readable hierarchy built through alignment and typographic weight.
- [GitHub Primer: Layout](https://primer.style/product/getting-started/foundations/layout/) — persistent navigation, main content, and evidence/detail regions.
- [ENGINSIGHT: Dashboard examples](https://docs.enginsight.com/docs/bedienung/plattform/dashboard) — real security product dashboard context, rather than fictional vulnerability content.

The implementation uses these as layout and usability references; it does not reuse third-party logos or screenshot assets.
