## Front-end ↔ Back-end Workflow

This guide summarizes how the SPA in `web/static` communicates with the Go server (`cmd/server/main.go`) and the analyzer package.

### Key API interactions

| UI action | JS handler | HTTP call | Go handler | Notes |
| --- | --- | --- | --- | --- |
| Load detector catalog | `loadDetectors()` | `GET /api/detectors` | `detectorsHandler` | Returns `analysis.Detectors()`—embedded `detectors.csv`. |
| Analyze uploaded logs | `fetch("/api/analyze")` | `POST /api/analyze` | `analyzeHandler` | Calls `analysis.Analyze()` on payload. |
| Load sample | `loadSample(id)` | `GET /api/samples/:id` | `sampleDetailHandler` | Backend embeds sample logs and analyzer output. |
| List field/detector metadata | `renderMapperExplorer` | `GET /api/detectors`, `GET /api/field-extractors` | `detectorsHandler`, `fieldExtractorsHandler` | Front-end cross-references `field_extractors.csv` rows with detector log types. |

### High-level flow

1. **Initial load**  
   Browser downloads `web/static/index.html`, `app.js`, `app.css`. The SPA immediately fetches `/api/detectors` to populate the detectors panel.

2. **User action → API call**  
   UI buttons trigger `fetch()` requests (for example, `/api/analyze`). The Go server routes requests to the appropriate handler where `analysis.Analyze()` is invoked.

3. **Analyzer work**  
   Inside `analysis.Analyze`, detectors, field catalogs, and extractor rules (loaded from CSVs via `loadFieldCatalog`, `loadFieldExtractors`, `loadDetectorSpecs`) parse and normalize log lines.

4. **Response rendering**  
   The SPA receives JSON containing parsed records, metrics, field catalog, pipeline snippets, etc. Functions such as `renderAnalysis` and `renderPipeline` update the DOM accordingly.

Refer to `docs/js-go-interactions/flow.drawio` for the visual diagram of this workflow.

![Front-end ↔ Back-end interactions](/docs/js-go-interactions/frontend-backend-workflow.png)
