## OTel Data Mapper

OTel Data Mapper is a small Go + browser application for exploring raw logs, detecting common log families, mapping extracted fields into OpenTelemetry-style attributes, and generating starter OpenTelemetry Collector configurations.

It is designed for quick schema exploration rather than production ingestion. You can paste logs, load bundled samples, inspect parsed records, and export starter normalization pipelines based on what the analyzer detects.

### What it does

- Detects common log families such as HTTP access logs, syslog, JSON logs, Windows events, DNS logs, Fluent Bit envelopes, CEF, LEEF, CloudTrail, and more
- Extracts fields into a normalized attribute model aligned with OTel naming where possible
- Generates starter OpenTelemetry Collector configs with:
  - receiver suggestions
  - `transform` processor OTTL statements
  - exporters
  - `service.pipelines.logs` wiring
- Produces additional mapping-oriented configs for OCSF, Splunk CIM, Elastic, ServiceNow, and CMDB exploration in the UI

### Architecture

- **Go HTTP backend** in `cmd/server/main.go` serves the SPA and exposes the analysis APIs
- **Analysis engine** in `internal/analysis` detects formats, extracts fields, builds normalized records, and generates pipeline blueprints
- **SPA frontend** in `web/static` renders samples, parsed records, mapping previews, and generated configs
- **Sample data** in `sample_logs/` and `internal/analysis/testdata/` exercises the detectors and parser logic

### Quick Start

#### Run locally

```bash
go run ./cmd/server
```

The server listens on `:8080` by default. Set `PORT` to override. Open `http://localhost:8080` in a browser.

#### Run with Docker

```bash
docker build -t otel-data-mapper .
mkdir -p data
docker run --rm -p 8080:8080 -v "$(pwd)/data:/data" otel-data-mapper
```

The container looks for CSV state (fields, extractor mappings) in `/data` by default. You can override this location with `OTEL_DATA_MAPPER_DATA_DIR` or even point to specific files via `OTEL_DATA_MAPPER_FIELD_CSV` / `OTEL_DATA_MAPPER_FIELD_EXTRACTORS`. Any new fields you discover through the UI and any auto-generated normalization extractors will be written back into that directory so they survive rebuilds.

Alternatively, you can use the provided `docker-compose.yml`:

```bash
docker compose up --build
```

### Testing

```bash
go test ./...
```

### Persistent field metadata

The analyzer now keeps two CSVs outside the binary:

| File | Purpose |
| --- | --- |
| `fields.csv` | Catalog of field names discovered across runs. New attributes parsed from logs are appended automatically. |
| `field_extractors.csv` | Declarative rules telling the normalization engine how to re-derive attributes (regex/JSON expressions). Defaults are populated for HTTP, Syslog, Windows, DNS resolver, Kubernetes, CEF, etc. Updates are persisted when you run with `/data` mounted. |

You can edit these files manually, or let the analyzer enrich them as new log types are parsed. This also powers the generated OpenTelemetry Collector output—every extractor row is emitted as an OTTL statement guarded by the detector regex.

### Notes

- The generated Collector configs are starter templates, not production-ready drop-in pipelines
- Receiver suggestions are heuristic and should be adjusted for your environment
- Sample data is synthetic or sanitized and included for detector development and UI demos

### License

MIT. See [LICENSE](LICENSE).
