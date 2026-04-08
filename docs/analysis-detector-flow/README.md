## Analyzer Metadata Flow

This mini-README highlights how `internal/analysis/analysis.go` collaborates with the CSV catalogs that describe detectors, field definitions, and extractor rules.

### Key files

| File | Purpose |
| --- | --- |
| `internal/analysis/detectors.csv` | Embedded registry of detector specs (name, log type, handler, regex). Parsed/load once at init via `loadDetectorSpecs()`. |
| `internal/analysis/fields.csv` (or `$OTEL_DATA_MAPPER_FIELD_CSV`) | Persistent catalog of known OTEL/Elastic field names. Loaded via `loadFieldCatalog()`, appended through `persistNewFields()`. |
| `internal/analysis/field_extractors.csv` (or `$OTEL_DATA_MAPPER_FIELD_EXTRACTORS`) | Declarative extractor rules keyed by log type. Loaded via `loadFieldExtractors()`, updated using `ensureFieldExtractor()` and `registerDefaultExtractors()`. |

### Runtime flow

1. **Startup initialization**
   - `init()` calls `loadFieldCatalog()`, `loadFieldExtractors()`, and `loadDetectorSpecs()`.
   - Each function resolves override locations through `OTEL_DATA_MAPPER_FIELD_CSV`, `OTEL_DATA_MAPPER_FIELD_EXTRACTORS`, and `OTEL_DATA_MAPPER_DATA_DIR`, falling back to embedded CSVs.
2. **Detector execution**
   - Parsed `detectors.csv` entries become `DetectorSpec` objects stored in `detectorSpecs`.
   - `Analyze()` iterates over incoming log lines, invoking `runDetectors()` which loops through `detectorSpecs` and executes the registered handler for matches.
3. **Field tracking**
   - Any attributes emitted by a detector or parser are aggregated in a `fieldSet`.
   - After analysis, `persistNewFields()` appends unknown fields into the catalog CSV and updates `ecsFieldSet`.
4. **Extractor management**
   - At startup, built-in extractors are registered via `registerDefaultExtractors()`, which internally calls `ensureFieldExtractor()`.
   - When new extractor logic is discovered (e.g., from detectors or heuristics), `ensureFieldExtractor()` writes them back to `field_extractors.csv`.

See `flow.drawio` in this folder for a visual of these interactions.

![Analyzer metadata interactions](analysis-workflow.png)
