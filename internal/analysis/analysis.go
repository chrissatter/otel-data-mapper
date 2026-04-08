package analysis

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// LogType represents the detected family for a log record.
type LogType string

const (
	LogTypeHTTPAccess   LogType = "http_access"
	LogTypeNginxIngress LogType = "nginx_ingress_access"
	LogTypeSyslog       LogType = "syslog"
	LogTypeJSON         LogType = "json_structured"
	LogTypeWindows      LogType = "windows_event"
	LogTypeWindowsXML   LogType = "windows_event_xml"
	LogTypeWindowsJSON  LogType = "windows_event_json"
	LogTypeKubernetes   LogType = "kubernetes_event"
	LogTypeJava         LogType = "java_application"
	LogTypeKeyValue     LogType = "key_value"
	LogTypeSecurity     LogType = "security_alert"
	LogTypeObjectStore  LogType = "object_storage_access"
	LogTypeCMS          LogType = "content_management"
	LogTypeBigtable     LogType = "gcp_bigtable_config"
	LogTypeHTTPClient   LogType = "http_client_error"
	LogTypeDNSResolver  LogType = "dns_resolver"
	LogTypeClickHouse   LogType = "clickhouse_log"
	LogTypeCEF          LogType = "cef_security"
	LogTypeCSVFirewall  LogType = "csv_firewall"
	LogTypeFluentBit    LogType = "fluentbit_router"
	LogTypeDNSEvent     LogType = "dns_event"
	LogTypeCiscoIOS     LogType = "cisco_ios"
	LogTypeApacheError  LogType = "apache_error"
	LogTypeGoAPI        LogType = "go_api_log"
	LogTypeCloudTrail   LogType = "aws_cloudtrail_event"
	LogTypeLEEF         LogType = "leef_log"
	LogTypeUnknown      LogType = "unknown"
)

// Record holds the normalized snapshot of a single log entry.
type Record struct {
	Raw        string            `json:"raw"`
	Type       LogType           `json:"type"`
	Timestamp  string            `json:"timestamp,omitempty"`
	Severity   string            `json:"severity,omitempty"`
	Body       string            `json:"body,omitempty"`
	Attributes map[string]string `json:"attributes"`
}

// OCSFRecord represents a projected view of a parsed record aligned to the OCSF schema.
type OCSFRecord struct {
	Raw        string            `json:"raw"`
	ClassName  string            `json:"className,omitempty"`
	EventType  string            `json:"eventType,omitempty"`
	Category   string            `json:"category,omitempty"`
	Status     string            `json:"status,omitempty"`
	Severity   string            `json:"severity,omitempty"`
	Timestamp  string            `json:"timestamp,omitempty"`
	Message    string            `json:"message,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// MetricCandidate describes a possible metric derivation surfaced by the analyzer.
type MetricCandidate struct {
	Name        string            `json:"name"`
	Type        string            `json:"type"`
	Unit        string            `json:"unit,omitempty"`
	Description string            `json:"description"`
	ForType     LogType           `json:"forType"`
	Attributes  map[string]string `json:"attributes,omitempty"`
	SampleValue float64           `json:"sampleValue"`
}

// PipelineBlueprint provides a starter pipeline configuration derived from the analysis.
type PipelineBlueprint struct {
	Title       string `json:"title"`
	Description string `json:"description"`
	Config      string `json:"config"`
}

// Result bundles the analysis outcome for a log sample.
type Result struct {
	Records       []Record             `json:"records"`
	OCSFRecords   []OCSFRecord         `json:"ocsfRecords,omitempty"`
	MetricHints   []MetricCandidate    `json:"metricHints"`
	DetectedTypes []LogType            `json:"detectedTypes"`
	TypePatterns  map[LogType][]string `json:"typePatterns,omitempty"`
	FieldCatalog  []string             `json:"fieldCatalog"`
	Notes         []string             `json:"notes"`
	Pipeline      *PipelineBlueprint   `json:"pipeline,omitempty"`
	OCSFPipeline  *PipelineBlueprint   `json:"ocsfPipeline,omitempty"`
	FieldOrigins  map[string][]LogType `json:"fieldOrigins,omitempty"`

	TypeRationales map[LogType]string `json:"typeRationales,omitempty"`
}

const (
	httpAccessPattern          = `^(?P<ip>\S+) (?P<ident>\S+) (?P<user>\S+) \[(?P<ts>[^\]]+)] "(?P<method>\S+) (?P<path>\S+) (?P<proto>[^"]*)" (?P<status>\d{3}) (?P<size>\S+)(?: "(?P<referrer>[^"]*)" "(?P<agent>[^"]*)")?$`
	nginxIngressPattern        = `^(?P<ip>\S+) (?P<ident>\S+) (?P<user>\S+) \[(?P<ts>[^\]]+)] "(?P<method>\S+) (?P<path>\S+) (?P<proto>[^"]*)" (?P<status>\d{3}) (?P<size>\S+) "(?P<referrer>[^"]*)" "(?P<agent>[^"]*)" (?P<req_length>\d+) (?P<req_time>[\d.]+) \[(?P<upstream_name>[^\]]*)] (?P<alt_upstream>\S+) (?P<upstream_addr>\S+) (?P<upstream_length>\S+) (?P<upstream_time>\S+) (?P<upstream_status>\d{3}) (?P<req_id>\S+)$`
	syslogPattern              = `^(?P<tsMon>\w{3})\s+(?P<tsDay>\d{1,2})\s+(?P<tsTime>\d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<process>[^\[:]+)(?:\[(?P<pid>\d+)\])?(?:\s*:\s+|\s+)(?P<body>.*)$`
	syslogExtendedPattern      = `^(?P<tsFull>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<process>[^\[:]+)(?:\[(?P<pid>\d+)\])?: (?P<body>.*)$`
	syslogBSDPattern           = `^<(?P<pri>\d+)>(?P<ts>[A-Z][a-z]{2}\s+\d{2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<tag>[A-Za-z0-9._-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$`
	kubernetesPattern          = `^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z) \[(?P<pod>[\w\-_.]+)\] \[(?P<severity>[^\]]+)\] (?P<message>.*)$`
	javaAppPattern             = `^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+) \[(?P<thread>[^\]]+)\] (?P<level>[A-Z]+) (?P<logger>[^ ]+) - (?P<message>.*)$`
	securityAlertPattern       = `^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z) ALERT \[Priority: (?P<priority>\d+)\] (?P<message>.*)$`
	objectStoragePattern       = `^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (?P<bucket>\S+) \[(?P<method>[A-Z]+)\] (?P<path>\S+) "(?P<user>[^"]*)" (?P<status>\d{3}) (?P<status_text>\S+) Bytes_Sent: (?P<bytes>\d+)`
	bigtableConfigPattern      = `^Creating new bigtable connections\. config = BigtableConfig\((?P<fields>.+)\)$`
	httpResponseErrorPattern   = `^Caught HttpResponse\(status=(?P<status>\d{3})\); (?P<message>.+)$`
	windowsSingleLinePattern   = `^(?P<timestamp>\d{2}/\d{2}/\d{4} \d{1,2}:\d{2}:\d{2} (?:AM|PM)) LogName=(?P<logName>\S+) SourceName=(?P<sourceName>.+?) EventCode=(?P<eventCode>\d+) EventType=(?P<eventType>\d+) Type=(?P<type>\S+) ComputerName=(?P<computerName>\S+) TaskCategory=(?P<taskCategory>[^ ]+) OpCode=(?P<opCode>\S+) RecordNumber=(?P<recordNumber>\S+) Keywords=(?P<keywords>.+?) Message=(?P<message>.*)$`
	windowsJSONPattern         = `(?s)^\{.*"EventID"\s*:\s*\d+.*"ProviderName"\s*:\s*"[^"]+".*}$`
	corednsPattern             = `^\[(?P<level>[A-Z]+)\]\s+(?P<client>\S+)\s+-\s+(?P<queryId>\d+)\s+"(?P<query>[^"]+)"\s+(?P<rcode>\S+)\s+(?P<flags>\S+)\s+(?P<size>\d+)\s+(?P<duration>\d+(?:\.\d+)?)$`
	clickHousePattern          = `^(?P<timestamp>\d{4}\.\d{2}\.\d{2} \d{2}:\d{2}:\d{2}\.\d{6}) \[\s*(?P<thread>\d+)\s*\]\s+(?P<context>\{.*?\})\s+<(?P<level>[A-Za-z]+)>\s+(?P<component>[^\s]+) \((?P<module>[^)]+)\):\s*(?P<message>.*)$`
	cefSyslogPattern           = `^<(?P<priority>\d+)>(?P<timestamp>\d{1,2}/\d{2}/\d{4} \d{2}:\d{2}(?::\d{2})?) (?P<host>\S+) (?P<cef>CEF:[^$]+)$`
	csvFirewallPattern         = `^"[^"]+"(,"[^"]*"){10,}$`
	fluentBitPattern           = `^\{\s*"date"\s*:\s*(?P<date>[-+0-9\.]+)\s*,\s*"container_name"\s*:\s*"(?P<container>[^"]+)".*"log"\s*:\s*"(?P<log>[^"]+)".*\}$`
	dnsResolverFallbackPattern = `^\[(?P<level>[A-Z]+)]\s+(?P<client>\S+)\s+-\s+(?P<queryId>\d+)\s+"(?P<query>[^"]+)"\s+(?P<rcode>\S+)\s+(?P<flags>\S+)\s+(?P<size>\d+)\s+(?P<duration>\S+)$`
	leadingTimestampPattern    = `^(?P<ts>\d{4}-\d{2}-\d{2}(?:T|\s)\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z)?)\s+`
	ciscoIOSPattern            = `^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) (?P<host>\S+) %(?P<facility>[A-Z0-9_-]+)-(?P<severity>\d+)-(?P<mnemonic>[A-Z0-9_-]+): (?P<message>.*)$`
	apacheErrorPattern         = `^\[(?P<timestamp>[^\]]+)\]\s+\[(?P<module>[^\]:]+):(?P<level>[^\]]+)\]\s+\[pid\s+(?P<pid>\d+):tid\s+(?P<tid>\d+)\]\s+\[client[: ](?P<client>[^\]]+)\]\s+(?P<message>.*)$`
	syslogRFC5424Pattern       = `^<(?P<pri>\d+)>(?P<version>\d+)\s+(?P<timestamp>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+(?P<procid>\S+)\s+(?P<msgid>\S+)\s+(?P<message>.*)$`
	leefPattern                = `^LEEF:(?P<leefVersion>[^|]+)\|(?P<vendor>[^|]*)\|(?P<product>[^|]*)\|(?P<prodVersion>[^|]*)\|(?P<eventID>[^|]*)\|(?P<body>.*)$`
	leefSyslogPattern          = `^<(?P<pri>\d+)>(?P<ts>[A-Z][a-z]{2}\s+\d{2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<leef>LEEF:.*)$`
	leefHostPattern            = `^(?P<ts>[A-Z][a-z]{2}\s+\d{2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<leef>LEEF:.*)$`
	goAPIPattern               = `^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z)\s+(?P<level>[A-Z]+)\s+(?P<source>[\w./-]+):(?P<line>\d+)\s+(?P<body>.*)$`
)

var (
	httpAccessRegex         *regexp.Regexp
	nginxIngressRegex       *regexp.Regexp
	syslogRegex             *regexp.Regexp
	syslogExtendedRegex     *regexp.Regexp
	syslogBSDRegex          *regexp.Regexp
	syslogRFC5424Regex      *regexp.Regexp
	kubernetesEventRegex    *regexp.Regexp
	javaAppRegex            *regexp.Regexp
	securityAlertRegex      *regexp.Regexp
	objectStorageRegex      *regexp.Regexp
	bigtableConfigRegex     *regexp.Regexp
	httpResponseErrorRegex  *regexp.Regexp
	windowsSingleLineRegex  *regexp.Regexp
	corednsRegex            *regexp.Regexp
	clickHouseRegex         *regexp.Regexp
	cefSyslogRegex          *regexp.Regexp
	csvFirewallRegex        *regexp.Regexp
	dnsResolverRegex        *regexp.Regexp
	fluentBitRegex          *regexp.Regexp
	infobloxDNSRegex        *regexp.Regexp
	leadingTimestampRegex   *regexp.Regexp
	ciscoIOSRegex           *regexp.Regexp
	apacheErrorRegex        *regexp.Regexp
	leefRegex               *regexp.Regexp
	leefSyslogRegex         *regexp.Regexp
	leefHostRegex           *regexp.Regexp
	goAPILogRegex           *regexp.Regexp
	cloudTrailRegex         *regexp.Regexp
	windowsJSONRegex        *regexp.Regexp
	goAPISpecRegex          = regexp.MustCompile(`\bspec:\{([^}]*)\}`)
	goAPILatencyRegex       = regexp.MustCompile(`\blatency:(?P<latency>\d+)(?P<unit>ms|s|us|ns)\b`)
	keyValuePairRegex       = regexp.MustCompile(`([A-Za-z0-9_.-]+)=("(?:[^"\\]|\\.)*"|\S+)`)
	securityDetailRegex     = regexp.MustCompile(`from (?P<src_ip>\d+\.\d+\.\d+\.\d+) to (?P<dst_ip>\d+\.\d+\.\d+\.\d+).*SID: (?P<sid>\d+)`)
	contentManagementRegex  *regexp.Regexp
	contentUUIDRegex        = regexp.MustCompile(`UUID=([a-fA-F0-9-]+)`)
	contentAuxRegex         = regexp.MustCompile(`auxId=([^,\s)]+)`)
	windowsExportStartRegex = regexp.MustCompile(`^\d{2}/\d{2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}\s+(?:AM|PM)$`)
)

type detectorContext struct {
	httpStatusCount       map[string]int
	httpSizeSum           map[string]float64
	jsonLevelCount        map[string]int
	jsonServiceCnt        map[string]int
	syslogProcCount       map[string]int
	goAPILatencySum       map[string]float64
	goAPILatencyCnt       map[string]int
	cloudTrailActionCount map[string]int
	notes                 *[]string
	lineIndex             int
}

type ocsfDescriptor struct {
	className string
	category  string
	eventType string
}

func init() {
	if err := loadFieldCatalog(); err != nil {
		panic(fmt.Sprintf("load field catalog: %v", err))
	}
	if err := loadFieldExtractors(); err != nil {
		panic(fmt.Sprintf("load field extractors: %v", err))
	}
	if err := loadDetectorSpecs(); err != nil {
		panic(fmt.Sprintf("load detector specs: %v", err))
	}
	registerDefaultExtractors()
}

func loadFieldCatalog() error {
	path := resolveFieldCatalogPath()
	fieldCatalogPath = path

	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if err := initializeFieldCatalog(path); err != nil {
				return fmt.Errorf("initialize fields.csv: %w", err)
			}
			file, err = os.Open(path)
			if err != nil {
				return fmt.Errorf("open fields.csv: %w", err)
			}
		} else {
			return fmt.Errorf("open fields.csv: %w", err)
		}
	}
	defer file.Close()

	reader := csv.NewReader(file)
	reader.TrimLeadingSpace = true
	reader.FieldsPerRecord = -1

	rows, err := reader.ReadAll()
	if err != nil {
		return fmt.Errorf("read fields.csv: %w", err)
	}

	if len(rows) == 0 {
		setFieldCatalogHeader(defaultFieldHeaderSet)
		return nil
	}

	setFieldCatalogHeader(rows[0])

	ecsFieldSet = make(map[string]struct{}, len(rows))
	ecsFieldLookup = make(map[string]string, len(rows))
	for _, row := range rows[1:] {
		field := extractFieldFromRow(row)
		if field == "" {
			continue
		}
		if _, ok := ecsFieldSet[field]; !ok {
			ecsFieldSet[field] = struct{}{}
		}
		if sanitized := sanitizeKeyForLookup(field); sanitized != "" {
			if _, exists := ecsFieldLookup[sanitized]; !exists {
				ecsFieldLookup[sanitized] = field
			}
		}
	}

	attributeKeyAliases = make(map[string]string, len(attributeAliasSource))
	for raw, target := range attributeAliasSource {
		sanitized := sanitizeKeyForLookup(raw)
		if sanitized == "" {
			continue
		}
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}
		if _, ok := ecsFieldSet[target]; ok {
			attributeKeyAliases[sanitized] = target
			continue
		}
		if canonical, ok := ecsFieldLookup[sanitizeKeyForLookup(target)]; ok {
			attributeKeyAliases[sanitized] = canonical
			continue
		}
		attributeKeyAliases[sanitized] = target
	}

	return nil
}

func resolveFieldCatalogPath() string {
	if override := firstNonEmptyEnv("OTEL_DATA_MAPPER_FIELD_CSV", "EDDM_FIELD_CSV"); override != "" {
		return override
	}

	candidates := make([]string, 0, 8)

	if base := firstNonEmptyEnv("OTEL_DATA_MAPPER_DATA_DIR", "EDDM_DATA_DIR"); base != "" {
		candidates = append(candidates, filepath.Join(base, "fields.csv"))
	}

	if info, err := os.Stat("/data"); err == nil && info.IsDir() {
		candidates = append(candidates, filepath.Join("/data", "fields.csv"))
	}

	candidates = append(candidates,
		"internal/analysis/fields.csv",
	)

	if wd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(wd, "internal/analysis/fields.csv"))
	}

	if execPath, err := os.Executable(); err == nil {
		execDir := filepath.Dir(execPath)
		candidates = append(candidates,
			filepath.Join(execDir, "internal/analysis/fields.csv"),
			filepath.Join(execDir, "..", "internal/analysis/fields.csv"),
		)
	}

	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}

	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		dir := filepath.Dir(candidate)
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return candidate
		}
	}

	if len(candidates) == 0 {
		return "internal/analysis/fields.csv"
	}

	return candidates[0]
}

func initializeFieldCatalog(path string) error {
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	if err := writer.Write(defaultFieldHeaderSet); err != nil {
		return err
	}
	writer.Flush()
	return writer.Error()
}

func setFieldCatalogHeader(header []string) {
	if len(header) == 0 {
		header = defaultFieldHeaderSet
	}
	fieldCatalogHeader = append([]string(nil), header...)
	fieldColumnIndex = columnIndex(fieldCatalogHeader, "Field")
	fieldSetColumnIndex = columnIndex(fieldCatalogHeader, "Field_Set")
}

func columnIndex(header []string, name string) int {
	target := strings.ToLower(strings.TrimSpace(name))
	for idx, value := range header {
		if strings.ToLower(strings.TrimSpace(value)) == target {
			return idx
		}
	}
	return -1
}

func extractFieldFromRow(row []string) string {
	if fieldColumnIndex >= 0 && fieldColumnIndex < len(row) {
		return strings.TrimSpace(row[fieldColumnIndex])
	}
	if len(row) == 0 {
		return ""
	}
	return strings.TrimSpace(row[len(row)-1])
}

func loadFieldExtractors() error {
	path := resolveFieldExtractorPath()
	fieldExtractorPath = path

	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if err := initializeFieldExtractorFile(path); err != nil {
				return fmt.Errorf("initialize field extractors: %w", err)
			}
			file, err = os.Open(path)
			if err != nil {
				return fmt.Errorf("open field extractors: %w", err)
			}
		} else {
			return fmt.Errorf("open field extractors: %w", err)
		}
	}
	defer file.Close()

	reader := csv.NewReader(file)
	reader.TrimLeadingSpace = true
	reader.FieldsPerRecord = -1

	rows, err := reader.ReadAll()
	if err != nil {
		return fmt.Errorf("read field extractors: %w", err)
	}

	if len(rows) == 0 {
		setFieldExtractorHeader(defaultFieldExtractorHeader)
		fieldExtractorRegistry = make(map[LogType]map[string]fieldExtractorSpec)
		return nil
	}

	setFieldExtractorHeader(rows[0])
	fieldExtractorRegistry = make(map[LogType]map[string]fieldExtractorSpec, len(rows))

	for _, row := range rows[1:] {
		logTypeVal := valueAt(row, extractorLogTypeIndex)
		fieldName := valueAt(row, extractorFieldIndex)
		method := strings.ToLower(valueAt(row, extractorMethodIndex))
		expression := valueAt(row, extractorExpressionIndex)
		alias := valueAt(row, extractorAliasIndex)

		if logTypeVal == "" || fieldName == "" || expression == "" {
			continue
		}
		if method == "" {
			method = "regex"
		}
		if method != "regex" && method != "json" {
			continue
		}

		logType := LogType(logTypeVal)
		if _, ok := fieldExtractorRegistry[logType]; !ok {
			fieldExtractorRegistry[logType] = make(map[string]fieldExtractorSpec)
		}
		if alias == "" {
			alias = sanitizeAlias(fieldName)
		}
		fieldExtractorRegistry[logType][fieldName] = fieldExtractorSpec{
			method:  method,
			pattern: expression,
			alias:   alias,
		}
	}

	return nil
}

func resolveFieldExtractorPath() string {
	if override := firstNonEmptyEnv("OTEL_DATA_MAPPER_FIELD_EXTRACTORS", "EDDM_FIELD_EXTRACTORS"); override != "" {
		return override
	}

	candidates := make([]string, 0, 8)

	if base := firstNonEmptyEnv("OTEL_DATA_MAPPER_DATA_DIR", "EDDM_DATA_DIR"); base != "" {
		candidates = append(candidates, filepath.Join(base, "field_extractors.csv"))
	}

	if info, err := os.Stat("/data"); err == nil && info.IsDir() {
		candidates = append(candidates, filepath.Join("/data", "field_extractors.csv"))
	}

	candidates = append(candidates,
		"internal/analysis/field_extractors.csv",
	)

	if wd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(wd, "internal/analysis/field_extractors.csv"))
	}

	if execPath, err := os.Executable(); err == nil {
		execDir := filepath.Dir(execPath)
		candidates = append(candidates,
			filepath.Join(execDir, "internal/analysis/field_extractors.csv"),
			filepath.Join(execDir, "..", "internal/analysis/field_extractors.csv"),
		)
	}

	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}

	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		dir := filepath.Dir(candidate)
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return candidate
		}
	}

	if len(candidates) == 0 {
		return "internal/analysis/field_extractors.csv"
	}

	return candidates[0]
}

func initializeFieldExtractorFile(path string) error {
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	if err := writer.Write(defaultFieldExtractorHeader); err != nil {
		return err
	}
	for _, row := range defaultFieldExtractorRows {
		if err := writer.Write(row); err != nil {
			return err
		}
	}
	writer.Flush()
	return writer.Error()
}

func setFieldExtractorHeader(header []string) {
	if len(header) == 0 {
		header = defaultFieldExtractorHeader
	}
	fieldExtractorHeader = append([]string(nil), header...)
	extractorLogTypeIndex = columnIndex(fieldExtractorHeader, "log_type")
	extractorFieldIndex = columnIndex(fieldExtractorHeader, "field")
	extractorMethodIndex = columnIndex(fieldExtractorHeader, "method")
	extractorExpressionIndex = columnIndex(fieldExtractorHeader, "expression")
	extractorAliasIndex = columnIndex(fieldExtractorHeader, "alias")
}

func valueAt(row []string, idx int) string {
	if idx >= 0 && idx < len(row) {
		return strings.TrimSpace(row[idx])
	}
	return ""
}

func loadDetectorSpecs() error {
	patternValues = make(map[string]string, len(patternDefaults))
	for key, val := range patternDefaults {
		patternValues[key] = val
	}

	reader := csv.NewReader(strings.NewReader(detectorsCSV))
	reader.TrimLeadingSpace = true
	reader.FieldsPerRecord = -1
	rows, err := reader.ReadAll()
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return fmt.Errorf("detectors.csv is empty")
	}

	headIdx := func(name string) int {
		headers := rows[0]
		for i, v := range headers {
			if strings.EqualFold(strings.TrimSpace(v), name) {
				return i
			}
		}
		return -1
	}

	nameIdx := headIdx("name")
	typeIdx := headIdx("type")
	patternKeyIdx := headIdx("pattern_key")
	patternIdx := headIdx("pattern")
	handlerIdx := headIdx("handler")
	descriptionIdx := headIdx("description")
	prettyIdx := headIdx("pretty_pattern")
	breakdownIdx := headIdx("regex_breakdown")
	if nameIdx == -1 || typeIdx == -1 || handlerIdx == -1 {
		return fmt.Errorf("detectors.csv missing required columns")
	}

	detectorSpecs = detectorSpecs[:0]
	for _, row := range rows[1:] {
		if len(row) == 0 {
			continue
		}
		name := strings.TrimSpace(row[nameIdx])
		if name == "" {
			continue
		}
		typeStr := strings.TrimSpace(row[typeIdx])
		patternKey := ""
		if patternKeyIdx >= 0 && patternKeyIdx < len(row) {
			patternKey = strings.TrimSpace(row[patternKeyIdx])
		}
		pattern := ""
		if patternIdx >= 0 && patternIdx < len(row) {
			pattern = strings.TrimSpace(row[patternIdx])
			pattern = unescapeDetectorPattern(pattern)
		}
		description := ""
		if descriptionIdx >= 0 && descriptionIdx < len(row) {
			description = strings.TrimSpace(row[descriptionIdx])
		}
		prettyPattern := ""
		if prettyIdx >= 0 && prettyIdx < len(row) {
			prettyPattern = normalizeMultiline(strings.TrimSpace(row[prettyIdx]))
		}
		var regexBreakdown []RegexBreakdownEntry
		if breakdownIdx >= 0 && breakdownIdx < len(row) {
			if raw := strings.TrimSpace(row[breakdownIdx]); raw != "" {
				if err := json.Unmarshal([]byte(raw), &regexBreakdown); err != nil {
					return fmt.Errorf("detector %q regex breakdown: %w", name, err)
				}
			}
		}
		handlerName := strings.TrimSpace(row[handlerIdx])
		if handlerName == "" {
			return fmt.Errorf("detector %q missing handler", name)
		}

		handler := handlerRegistry[handlerName]
		if handler == nil {
			return fmt.Errorf("detector %q references unknown handler %q", name, handlerName)
		}

		actualPattern := pattern
		if actualPattern == "" && patternKey != "" {
			if def, ok := patternDefaults[patternKey]; ok {
				actualPattern = def
			}
		}

		var compiled *regexp.Regexp
		if actualPattern != "" {
			var err error
			compiled, err = regexp.Compile(actualPattern)
			if err != nil {
				return fmt.Errorf("compile pattern for %q: %w", name, err)
			}
			if patternKey != "" {
				patternValues[patternKey] = actualPattern
				if target, ok := regexTargets[patternKey]; ok {
					*target = compiled
				}
			}
		}

		spec := &DetectorSpec{
			Name:           name,
			Type:           LogType(strings.TrimSpace(typeStr)),
			PatternKey:     patternKey,
			Pattern:        actualPattern,
			Regex:          compiled,
			HandlerName:    handlerName,
			Handler:        handler,
			Description:    description,
			PrettyPattern:  prettyPattern,
			RegexBreakdown: regexBreakdown,
		}
		detectorSpecs = append(detectorSpecs, spec)
	}

	for key, target := range regexTargets {
		if target == nil || *target != nil {
			continue
		}
		pattern := patternValues[key]
		if pattern == "" {
			pattern = patternDefaults[key]
		}
		if pattern == "" {
			continue
		}
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			return fmt.Errorf("compile default pattern for %s: %w", key, err)
		}
		*target = compiled
	}

	updateDerivedPatterns()
	return nil
}

func updateDerivedPatterns() {
	syslogPatternStr := patternValues["syslog"]
	if syslogPatternStr == "" {
		syslogPatternStr = syslogPattern
	}
	syslogRegexPatterns = map[string]string{
		"host":    syslogPatternStr,
		"process": syslogPatternStr,
		"pid":     syslogPatternStr,
		"message": syslogPatternStr,
	}

	if pattern, ok := patternValues["leading_timestamp"]; ok {
		if compiled, err := regexp.Compile(pattern); err == nil {
			leadingTimestampRegex = compiled
		}
	} else if leadingTimestampRegex == nil {
		leadingTimestampRegex = regexp.MustCompile(leadingTimestampPattern)
	}

	logTypePatternCatalog = map[LogType][]string{
		LogTypeHTTPAccess:   patternSlice("http_access"),
		LogTypeNginxIngress: patternSlice("nginx_ingress_access"),
		LogTypeSyslog:       patternSlice("syslog", "syslog_extended", "syslog_rfc5424"),
		LogTypeKubernetes:   patternSlice("kubernetes"),
		LogTypeJava:         patternSlice("java_app"),
		LogTypeSecurity:     patternSlice("security_alert"),
		LogTypeObjectStore:  patternSlice("object_storage"),
		LogTypeKeyValue:     patternSlice("leading_timestamp"),
		LogTypeCMS:          patternSlice("content_management"),
		LogTypeBigtable:     patternSlice("bigtable"),
		LogTypeHTTPClient:   patternSlice("http_response_error"),
		LogTypeDNSResolver:  patternSlice("coredns", "dns_resolver_fallback"),
		LogTypeClickHouse:   patternSlice("clickhouse"),
		LogTypeCEF:          patternSlice("cef_syslog"),
		LogTypeCSVFirewall:  patternSlice("csv_firewall"),
		LogTypeFluentBit:    patternSlice("fluentbit"),
		LogTypeWindows:      patternSlice("windows_single_line"),
		LogTypeWindowsXML:   patternSlice("windows_event_xml"),
		LogTypeCiscoIOS:     patternSlice("cisco_ios"),
		LogTypeApacheError:  patternSlice("apache_error"),
		LogTypeGoAPI:        patternSlice("go_api_log"),
		LogTypeWindowsJSON:  patternSlice("windows_event_json"),
	}
}

func patternSlice(keys ...string) []string {
	var out []string
	for _, key := range keys {
		if val := patternValueFor(key); val != "" {
			out = append(out, val)
		}
	}
	return out
}

func patternValueFor(key string) string {
	if key == "" {
		return ""
	}
	if val := patternValues[key]; val != "" {
		return val
	}
	return patternDefaults[key]
}

func isWindowsLogType(t LogType) bool {
	return t == LogTypeWindows || t == LogTypeWindowsXML || t == LogTypeWindowsJSON
}

var httpRegexPatterns = map[string]string{
	"client.address":              `^(?P<client_address>\S+)`,
	"http.request.method":         `"(?P<http_request_method>[A-Z]+)\s`,
	"url.path":                    `"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s(?P<url_path>[^ ]+)`,
	"http.response.status_code":   `"\s(?P<http_response_status_code>\d{3})\s`,
	"http.response.body.size":     `"\s\d{3}\s(?P<http_response_body_size>\d+)`,
	"http.request.header.referer": `"\s\d{3}\s\d+\s"(?P<http_request_header_referer>[^"]*)"`,
	"user_agent.original":         `" "(?P<user_agent_original>.+)"$`,
}

var nginxIngressRegexPatterns = map[string]string{
	"client.address":                           `^(?P<client_address>\S+)`,
	"http.request.method":                      `"(?P<http_request_method>[A-Z]+)\s`,
	"url.path":                                 `"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s(?P<url_path>[^ ]+)`,
	"http.response.status_code":                `"\s(?P<http_response_status_code>\d{3})\s`,
	"http.response.body.bytes":                 `"\s\d{3}\s(?P<http_response_body_bytes>\d+)`,
	"http.request.header.referer":              `"\s\d{3}\s\d+\s"(?P<http_request_header_referer>[^"]*)"`,
	"user_agent.original":                      `"\s"(?P<user_agent_original>[^"]*)"\s\d+`,
	"http.request.bytes":                       `"\s"[^"]*"\s(?P<http_request_bytes>\d+)`,
	"event.duration":                           `"\s"[^"]*"\s\d+\s(?P<event_duration>[\d.]+)\s`,
	"service.target.name":                      `\[(?P<service_target_name>[^\]]*)]`,
	"destination.address":                      `]\s\S+\s(?P<destination_address>[^: ]+):(?P<destination_port>\d+)`,
	"destination.port":                         `]\s\S+\s(?P<destination_address>[^: ]+):(?P<destination_port>\d+)`,
	"http.request.id":                          `(?P<http_request_id>[A-Za-z0-9-]+)$`,
	"reverse_proxy.upstream.response.time_sec": `\s(?P<reverse_proxy_upstream_response_time_sec>[\d.]+)\s\d{3}\s[A-Za-z0-9-]+$`,
	"reverse_proxy.upstream.status_code":       `\s(?P<reverse_proxy_upstream_status_code>\d{3})\s[A-Za-z0-9-]+$`,
}

var syslogRegexPatterns map[string]string

var syslogRegexGroup = map[string]string{
	"host":    "host",
	"process": "process",
	"pid":     "pid",
	"message": "body",
}

var (
	fieldCatalogPath      string
	fieldCatalogHeader    []string
	fieldColumnIndex      = -1
	fieldSetColumnIndex   = -1
	fieldCatalogMutex     sync.Mutex
	defaultFieldHeaderSet = []string{"ECS_Version", "Indexed", "Field_Set", "Field", "Type", "Level", "Normalization", "Example", "Description"}

	fieldExtractorPath          string
	fieldExtractorHeader        []string
	extractorLogTypeIndex       = -1
	extractorFieldIndex         = -1
	extractorMethodIndex        = -1
	extractorExpressionIndex    = -1
	extractorAliasIndex         = -1
	fieldExtractorRegistry      = make(map[LogType]map[string]fieldExtractorSpec)
	fieldExtractorMutex         sync.Mutex
	defaultFieldExtractorHeader = []string{"log_type", "field", "method", "expression", "alias"}
	defaultFieldExtractorRows   = [][]string{
		{"cef_security", "cef.device_product", "regex", `CEF:[^|]*\|[^|]*\|(?P<device_product>[^|]*)\|`, "device_product"},
	}
	canonicalJSONKeys      = make(map[string]string)
	canonicalJSONOverrides = map[string]string{
		"host.name":                 "host",
		"client.address":            "client",
		"http.request.method":       "method",
		"http.response.status_code": "status",
		"http.response.body.bytes":  "bytes_sent",
		"url.path":                  "request",
		"user_agent.original":       "user_agent,userAgent",
		"http.summary":              "summary",
		"message":                   "message",
		"@timestamp":                "time_local,eventTime",
		"event.action":              "eventName",
		"event.category":            "eventCategory",
		"event.type":                "eventType",
		"event.provider":            "eventSource",
		"event.id":                  "eventID",
		"event.version":             "eventVersion",
		"event.outcome":             "responseElements.ConsoleLogin",
		"cloud.region":              "awsRegion",
		"cloud.account.id":          "recipientAccountId,userIdentity.accountId",
		"source.ip":                 "sourceIPAddress",
		"service.name":              "service,eventSource",
		"user.name":                 "userIdentity.userName",
		"user.id":                   "userIdentity.principalId",
		"user.type":                 "userIdentity.type",
		"user.arn":                  "userIdentity.arn",
		"auth.mfa.id":               "additionalEventData.MFAIdentifier",
		"auth.mfa.result":           "additionalEventData.MFAUsed",
		"http.request.referrer":     "additionalEventData.LoginTo",
	}
)

type fieldExtractorSpec struct {
	method  string
	pattern string
	alias   string
}

var patternDefaults = map[string]string{
	"http_access":           httpAccessPattern,
	"nginx_ingress_access":  nginxIngressPattern,
	"syslog":                syslogPattern,
	"syslog_extended":       syslogExtendedPattern,
	"syslog_bsd":            syslogBSDPattern,
	"syslog_rfc5424":        syslogRFC5424Pattern,
	"kubernetes":            kubernetesPattern,
	"java_app":              javaAppPattern,
	"security_alert":        securityAlertPattern,
	"object_storage":        objectStoragePattern,
	"bigtable":              bigtableConfigPattern,
	"http_response_error":   httpResponseErrorPattern,
	"windows_single_line":   windowsSingleLinePattern,
	"csv_firewall":          csvFirewallPattern,
	"coredns":               corednsPattern,
	"dns_resolver_fallback": dnsResolverFallbackPattern,
	"clickhouse":            clickHousePattern,
	"cef_syslog":            cefSyslogPattern,
	"fluentbit":             fluentBitPattern,
	"infoblox_dns":          `^"[^"]+":"[^"]+"(?:,\s*"[^"]+":"[^"]+")*$`,
	"leading_timestamp":     leadingTimestampPattern,
	"cisco_ios":             ciscoIOSPattern,
	"apache_error":          apacheErrorPattern,
	"leef":                  leefPattern,
	"leef_syslog":           leefSyslogPattern,
	"leef_host":             leefHostPattern,
	"go_api_log":            goAPIPattern,
	"aws_cloudtrail":        `^\{.*"eventSource"\s*:\s*"[^"]+".*\}$`,
	"windows_event_xml":     `(?s)^<Event[\\s>].*?</Event>`,
	"windows_event_json":    windowsJSONPattern,
}

var patternValues = map[string]string{}

var regexTargets = map[string]**regexp.Regexp{
	"http_access":           &httpAccessRegex,
	"nginx_ingress_access":  &nginxIngressRegex,
	"syslog":                &syslogRegex,
	"syslog_extended":       &syslogExtendedRegex,
	"syslog_bsd":            &syslogBSDRegex,
	"syslog_rfc5424":        &syslogRFC5424Regex,
	"kubernetes":            &kubernetesEventRegex,
	"java_app":              &javaAppRegex,
	"security_alert":        &securityAlertRegex,
	"content_management":    &contentManagementRegex,
	"object_storage":        &objectStorageRegex,
	"bigtable":              &bigtableConfigRegex,
	"http_response_error":   &httpResponseErrorRegex,
	"windows_single_line":   &windowsSingleLineRegex,
	"csv_firewall":          &csvFirewallRegex,
	"coredns":               &corednsRegex,
	"dns_resolver_fallback": &dnsResolverRegex,
	"clickhouse":            &clickHouseRegex,
	"cef_syslog":            &cefSyslogRegex,
	"fluentbit":             &fluentBitRegex,
	"infoblox_dns":          &infobloxDNSRegex,
	"leading_timestamp":     &leadingTimestampRegex,
	"cisco_ios":             &ciscoIOSRegex,
	"apache_error":          &apacheErrorRegex,
	"leef":                  &leefRegex,
	"leef_syslog":           &leefSyslogRegex,
	"leef_host":             &leefHostRegex,
	"go_api_log":            &goAPILogRegex,
	"aws_cloudtrail":        &cloudTrailRegex,
	"windows_event_json":    &windowsJSONRegex,
}

type detectorHandler func(string, *detectorContext) *Record

type DetectorSpec struct {
	Name           string
	Type           LogType
	PatternKey     string
	Pattern        string
	Regex          *regexp.Regexp
	HandlerName    string
	Handler        detectorHandler
	Description    string
	PrettyPattern  string
	RegexBreakdown []RegexBreakdownEntry
}

// DetectorDefinition describes a configured detector for UI and debugging usage.
type DetectorDefinition struct {
	Name           string                `json:"name"`
	Type           LogType               `json:"type"`
	PatternKey     string                `json:"patternKey"`
	Pattern        string                `json:"pattern"`
	Handler        string                `json:"handler"`
	Description    string                `json:"description"`
	PrettyPattern  string                `json:"prettyPattern"`
	RegexBreakdown []RegexBreakdownEntry `json:"regexBreakdown"`
}

// FieldExtractorDefinition describes a configured field extractor for UI usage.
type FieldExtractorDefinition struct {
	LogType    LogType `json:"logType"`
	Field      string  `json:"field"`
	Method     string  `json:"method"`
	Expression string  `json:"expression"`
	Alias      string  `json:"alias,omitempty"`
}

// RegexBreakdownEntry documents a portion of a regex pattern in plain language.
type RegexBreakdownEntry struct {
	Part    string `json:"part"`
	Meaning string `json:"meaning"`
}

var detectorSpecs []*DetectorSpec

var handlerRegistry = map[string]detectorHandler{
	"windows_single":     detectWindowsSingleLine,
	"windows_json":       detectWindowsJSON,
	"windows_xml":        detectWindowsXML,
	"windows_header":     detectWindowsHeaderLine,
	"csv_firewall":       detectCSVFirewall,
	"coredns":            detectCoreDNS,
	"clickhouse":         detectClickHouse,
	"cef":                detectCEF,
	"fluent_bit":         detectFluentBit,
	"infoblox_dns":       detectInfobloxDNS,
	"kubernetes":         detectKubernetes,
	"java":               detectJava,
	"security":           detectSecurityAlert,
	"content_management": detectContentManagement,
	"bigtable":           detectBigtable,
	"http_client_error":  detectHTTPResponseError,
	"http_access":        detectHTTPAccess,
	"nginx_ingress":      detectNginxIngressAccess,
	"syslog_standard":    detectSyslog,
	"syslog_extended":    detectSyslogExtended,
	"syslog_rfc5424":     detectSyslogRFC5424,
	"json_auto":          detectJSONLine,
	"object_storage":     detectObjectStorage,
	"key_value":          detectKeyValue,
	"cisco_ios":          detectCiscoIOS,
	"apache_error":       detectApacheError,
	"leef":               detectLEEF,
	"leef_syslog":        detectLEEFSyslog,
	"leef_host":          detectLEEFHost,
	"go_api":             detectGoAPILog,
	"aws_cloudtrail":     detectCloudTrail,
}

var detectorDescriptions = map[string]string{
	"windows_single_line":   "Single-line Windows Event Log exports with timestamp and key=value fields (LogName=, SourceName=, EventCode=, etc.).",
	"csv_firewall":          "Quoted CSV firewall telemetry rows containing at least a dozen columns of metadata.",
	"coredns":               "CoreDNS resolver logs showing level, client IP, query ID, query string, return code, flags, and duration.",
	"dns_resolver_fallback": "DNS resolver fallback format similar to CoreDNS but with a free-form duration column.",
	"clickhouse":            "ClickHouse server logs listing timestamp, thread, context JSON, severity, component, module, and message.",
	"cef_syslog":            "Syslog envelope that wraps an ArcSight CEF payload beginning with CEF:vendor|product|version.",
	"fluentbit":             "Fluent Bit router JSON events featuring date, container_name, and log fields.",
	"infoblox_dns":          "Infoblox DNS/Threat Insight feeds expressed as quoted key:value pairs (\"QName\":\"...\",\"QType\":\"...\").",
	"kubernetes":            "Kubernetes event logs with ISO8601 timestamp, pod name in brackets, severity, and description.",
	"java_app":              "Java application log pattern with timestamp, thread, uppercase level, logger, and message.",
	"security_alert":        "Snort/Suricata-style ALERT lines that include ISO timestamp and [Priority:N] metadata.",
	"content_management":    "SharePoint or M365 content management alerts mentioning a blocklisted object move/copy.",
	"bigtable":              "Google Cloud Bigtable client messages creating connections with BigtableConfig(...).",
	"http_response_error":   "Application errors formatted as Caught HttpResponse(status=###); <message>.",
	"http_access":           "HTTP access logs in Combined/Common Log Format with IP, ident, user, timestamp, request, status, size, referrer, and agent.",
	"nginx_ingress_access":  "NGINX ingress controller access logs with upstream timing, request length, and request IDs.",
	"cisco_ios":             "Cisco IOS syslog signatures that look like %FACILITY-SEVERITY-MNEMONIC: message.",
	"syslog":                "Traditional BSD syslog entries (Mon DD HH:MM:SS host process[pid]: message).",
	"syslog_extended":       "Syslog variant with full ISO date (YYYY-MM-DD HH:MM:SS host process[pid]: message).",
	"syslog_bsd":            "Priority-prefixed (<PRI>) BSD syslog events with host, tag, optional pid, and message.",
	"syslog_rfc5424":        "RFC5424 structured syslog entries (<PRI>VERSION TIMESTAMP HOST APP PROCID MSGID MSG).",
	"leef":                  "Raw LEEF (Log Event Extended Format) payloads that begin with LEEF:version|vendor|product|....",
	"leef_syslog":           "Syslog envelope carrying a LEEF payload with priority and host prefix.",
	"leef_host":             "Timestamp + host-prefixed LEEF payloads (no syslog priority).",
	"json_auto":             "Generic structured JSON log lines.",
	"object_storage":        "Object storage access logs including bucket, HTTP method, path, user, status text, and bytes sent.",
	"leading_timestamp":     "Key/value logs that start with an ISO-like timestamp followed by attribute pairs.",
	"apache_error":          "Apache HTTPD error_log entries containing module, level, pid/tid, client, and message.",
	"go_api":                "Go application logs emitting timestamp, level, source file:line, and structured key/value segments.",
	"aws_cloudtrail":        "AWS CloudTrail JSON management events (e.g., ConsoleLogin) with user identity and response metadata.",
}

type regexExplanation struct {
	Pretty    string
	Breakdown []RegexBreakdownEntry
}

var detectorRegexBreakdowns = map[string]regexExplanation{
	"nginx_ingress_access": {
		Pretty: `^(?P<ip>\S+) (?P<ident>\S+) (?P<user>\S+) \[(?P<ts>[^\]]+)]
 "(?P<method>\S+) (?P<path>\S+) (?P<proto>[^"]*)"
 (?P<status>\d{3}) (?P<size>\S+)
 "(?P<referrer>[^"]*)" "(?P<agent>[^"]*)"
 (?P<req_length>\d+) (?P<req_time>[\d.]+)
 \[(?P<upstream_name>[^\]]*)]
 (?P<alt_upstream>\S+) (?P<upstream_addr>\S+) (?P<upstream_length>\S+) (?P<upstream_time>\S+) (?P<upstream_status>\d{3}) (?P<req_id>\S+)$`,
		Breakdown: []RegexBreakdownEntry{
			{Part: "^", Meaning: "Start of line"},
			{Part: `(?P<ip>\S+)`, Meaning: "Client IP"},
			{Part: `(?P<ident>\S+) (?P<user>\S+)`, Meaning: "Ident/user placeholders"},
			{Part: `\[(?P<ts>[^\]]+)]`, Meaning: "Local timestamp"},
			{Part: `(?P<method>\S+) (?P<path>\S+) (?P<proto>[^"]*)`, Meaning: "HTTP method, path (with query), and protocol"},
			{Part: `(?P<status>\d{3}) (?P<size>\S+)`, Meaning: "Status code and bytes sent to client"},
			{Part: `(?P<referrer>[^"]*)`, Meaning: "HTTP referrer"},
			{Part: `(?P<agent>[^"]*)`, Meaning: "User agent string"},
			{Part: `(?P<req_length>\d+)`, Meaning: "Request length bytes"},
			{Part: `(?P<req_time>[\d.]+)`, Meaning: "Total request time seconds"},
			{Part: `(?P<upstream_name>[^\]]*)`, Meaning: "Upstream/backend name"},
			{Part: `(?P<alt_upstream>\S+)`, Meaning: "Alternate upstream label"},
			{Part: `(?P<upstream_addr>\S+)`, Meaning: "Upstream address:port"},
			{Part: `(?P<upstream_length>\S+)`, Meaning: "Upstream response length"},
			{Part: `(?P<upstream_time>\S+)`, Meaning: "Upstream response time seconds"},
			{Part: `(?P<upstream_status>\d{3})`, Meaning: "Upstream status code"},
			{Part: `(?P<req_id>\S+)`, Meaning: "Request ID"},
			{Part: `$`, Meaning: "End of line"},
		},
	},
	"cisco_ios": {
		Pretty: `^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})
 (?P<host>\S+)
 %(?P<facility>[A-Z0-9_-]+)
 -
 (?P<severity>\d+)
 -
 (?P<mnemonic>[A-Z0-9_-]+):
 (?P<message>.*)$`,
		Breakdown: []RegexBreakdownEntry{
			{Part: "^", Meaning: "Start of line"},
			{Part: `(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})`, Meaning: "Timestamp such as Nov 08 20:18:28 (%b %d %H:%M:%S)"},
			{Part: `(?P<host>\S+)`, Meaning: "Hostname or device identifier (no spaces)"},
			{Part: `%`, Meaning: "Literal percent sign preceding Cisco facility codes"},
			{Part: `(?P<facility>[A-Z0-9_-]+)`, Meaning: "Facility code (e.g., LINK, IP, SEC)"},
			{Part: `-`, Meaning: "Dash separator"},
			{Part: `(?P<severity>\d+)`, Meaning: "Numeric severity (0–7)"},
			{Part: `-`, Meaning: "Dash separator"},
			{Part: `(?P<mnemonic>[A-Z0-9_-]+)`, Meaning: "Cisco mnemonic identifier"},
			{Part: `:`, Meaning: "Literal colon delimiter"},
			{Part: `(?P<message>.*)`, Meaning: "Remaining message text"},
			{Part: `$`, Meaning: "End of line"},
		},
	},
	"go_api": {
		Pretty: `^(?P<timestamp>\w{4}-\w{2}-\w{2}T\w{2}:\w{2}:\w{2}\.\w+Z)
 (?P<level>[A-Z]+)
 (?P<source>[\w./-]+):(?P<line>\d+)
 (?P<body>.*)$`,
		Breakdown: []RegexBreakdownEntry{
			{Part: "^", Meaning: "Start of line"},
			{Part: `(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z)`, Meaning: "RFC3339 timestamp"},
			{Part: `(?P<level>[A-Z]+)`, Meaning: "Uppercase log level"},
			{Part: `(?P<source>[\w./-]+):(?P<line>\d+)`, Meaning: "Source file path and line number"},
			{Part: `(?P<body>.*)`, Meaning: "Message plus trailing key/value segments"},
			{Part: `$`, Meaning: "End of line"},
		},
	},
	"aws_cloudtrail": {
		Pretty: `{
  "eventTime": "...",
  "eventName": "...",
  "eventSource": "...",
  "responseElements": { "ConsoleLogin": "..." },
  "userIdentity": { "userName": "...", "principalId": "..." }
}`,
		Breakdown: []RegexBreakdownEntry{
			{Part: "^", Meaning: "Start of JSON object"},
			{Part: `"eventTime": "..."`, Meaning: "Event timestamp"},
			{Part: `"eventName": "..."`, Meaning: "Action name"},
			{Part: `"eventSource": "..."`, Meaning: "Service emitting the event"},
			{Part: `"responseElements": { ... }`, Meaning: "Outcome metadata (e.g., ConsoleLogin)"},
			{Part: `"userIdentity": { ... }`, Meaning: "Actor identity block"},
			{Part: "}", Meaning: "End of JSON object"},
		},
	},
}

func describeDetector(spec *DetectorSpec) string {
	if spec == nil {
		return ""
	}
	if spec.Description != "" {
		return spec.Description
	}
	lookup := func(keys ...string) string {
		for _, key := range keys {
			key = strings.ToLower(strings.TrimSpace(key))
			if key == "" {
				continue
			}
			if desc, ok := detectorDescriptions[key]; ok && desc != "" {
				return desc
			}
		}
		return ""
	}
	if desc := lookup(spec.PatternKey, spec.Name, spec.HandlerName, string(spec.Type)); desc != "" {
		return desc
	}
	if spec.Pattern != "" {
		return fmt.Sprintf("Matches log lines with regex %s", spec.Pattern)
	}
	if spec.PatternKey != "" {
		return fmt.Sprintf("Matches log lines following the %s pattern.", spec.PatternKey)
	}
	if spec.Name != "" {
		return fmt.Sprintf("Matches log lines categorized as %s.", spec.Name)
	}
	return fmt.Sprintf("Matches log type %s.", spec.Type)
}

func explainRegex(spec *DetectorSpec) (string, []RegexBreakdownEntry) {
	if spec == nil {
		return "", nil
	}
	if spec.PrettyPattern != "" || len(spec.RegexBreakdown) > 0 {
		return spec.PrettyPattern, spec.RegexBreakdown
	}
	lookup := func(keys ...string) (string, []RegexBreakdownEntry) {
		for _, key := range keys {
			key = strings.ToLower(strings.TrimSpace(key))
			if key == "" {
				continue
			}
			if exp, ok := detectorRegexBreakdowns[key]; ok {
				return exp.Pretty, exp.Breakdown
			}
		}
		return "", nil
	}
	if pretty, breakdown := lookup(spec.PatternKey, spec.Name, spec.HandlerName, string(spec.Type)); breakdown != nil || pretty != "" {
		return pretty, breakdown
	}
	return "", nil
}

func normalizeMultiline(input string) string {
	if input == "" {
		return ""
	}
	input = strings.ReplaceAll(input, "\r\n", "\n")
	input = strings.Trim(input, "\n")
	return input
}

// Detectors returns the list of registered detector definitions.
func Detectors() []DetectorDefinition {
	defs := make([]DetectorDefinition, 0, len(detectorSpecs))
	for _, spec := range detectorSpecs {
		if spec == nil {
			continue
		}
		pretty, breakdown := explainRegex(spec)
		defs = append(defs, DetectorDefinition{
			Name:           spec.Name,
			Type:           spec.Type,
			PatternKey:     spec.PatternKey,
			Pattern:        spec.Pattern,
			Handler:        spec.HandlerName,
			Description:    describeDetector(spec),
			PrettyPattern:  pretty,
			RegexBreakdown: breakdown,
		})
	}
	sort.Slice(defs, func(i, j int) bool {
		return defs[i].Name < defs[j].Name
	})
	return defs
}

// FieldExtractors returns all configured field extractors grouped by log type.
func FieldExtractors() []FieldExtractorDefinition {
	fieldExtractorMutex.Lock()
	defer fieldExtractorMutex.Unlock()

	defs := make([]FieldExtractorDefinition, 0, len(fieldExtractorRegistry))
	for lt, fields := range fieldExtractorRegistry {
		for field, spec := range fields {
			defs = append(defs, FieldExtractorDefinition{
				LogType:    lt,
				Field:      field,
				Method:     spec.method,
				Expression: spec.pattern,
				Alias:      spec.alias,
			})
		}
	}
	sort.Slice(defs, func(i, j int) bool {
		if defs[i].LogType == defs[j].LogType {
			return defs[i].Field < defs[j].Field
		}
		return defs[i].LogType < defs[j].LogType
	})
	return defs
}

//go:embed detectors.csv
var detectorsCSV string

var (
	logTypePatternCatalog map[LogType][]string
	ecsFieldSet           map[string]struct{}
	ecsFieldLookup        map[string]string
	attributeKeyAliases   map[string]string
	ciscoInterfaceRegex   = regexp.MustCompile(`Line protocol on Interface (?P<interface>[^,]+), changed state to (?P<state>\w+)`)
	windowsSectionHeaders = []string{
		"Subject",
		"New Logon",
		"Logon Information",
		"Process Information",
		"Network Information",
		"Detailed Authentication Information",
	}
	windowsDetailKeys = []string{
		"Security ID",
		"Account Name",
		"Account Domain",
		"Logon ID",
		"Linked Logon ID",
		"Logon GUID",
		"Logon Type",
		"Restricted Admin Mode",
		"Virtual Account",
		"Elevated Token",
		"Impersonation Level",
		"Network Account Name",
		"Network Account Domain",
		"Process ID",
		"Process Name",
		"Workstation Name",
		"Source Network Address",
		"Source Port",
		"Logon Process",
		"Authentication Package",
		"Transited Services",
		"Package Name (NTLM only)",
		"Key Length",
	}
	windowsDetailSectionFallback = map[string]string{
		"Logon Type":             "Logon Information",
		"Restricted Admin Mode":  "Logon Information",
		"Virtual Account":        "Logon Information",
		"Elevated Token":         "Logon Information",
		"Impersonation Level":    "Logon Information",
		"Process ID":             "Process Information",
		"Process Name":           "Process Information",
		"Workstation Name":       "Network Information",
		"Source Network Address": "Network Information",
		"Source Port":            "Network Information",
		"Logon Process":          "Detailed Authentication Information",
		"Authentication Package": "Detailed Authentication Information",
		"Key Length":             "Detailed Authentication Information",
	}
)

type windowsEventXML struct {
	XMLName   xml.Name            `xml:"Event"`
	System    windowsXMLSystem    `xml:"System"`
	EventData windowsXMLEventData `xml:"EventData"`
}

type windowsXMLSystem struct {
	Provider struct {
		Name string `xml:"Name,attr"`
		GUID string `xml:"Guid,attr"`
	} `xml:"Provider"`
	EventID     string `xml:"EventID"`
	Version     string `xml:"Version"`
	Level       string `xml:"Level"`
	Task        string `xml:"Task"`
	Opcode      string `xml:"Opcode"`
	Keywords    string `xml:"Keywords"`
	TimeCreated struct {
		SystemTime string `xml:"SystemTime,attr"`
	} `xml:"TimeCreated"`
	EventRecordID string `xml:"EventRecordID"`
	Channel       string `xml:"Channel"`
	Computer      string `xml:"Computer"`
	Security      struct {
		UserID string `xml:"UserID,attr"`
	} `xml:"Security"`
	Execution struct {
		ProcessID string `xml:"ProcessID,attr"`
		ThreadID  string `xml:"ThreadID,attr"`
	} `xml:"Execution"`
	Correlation struct {
		ActivityID string `xml:"ActivityID,attr"`
	} `xml:"Correlation"`
}

type windowsXMLEventData struct {
	Data []windowsXMLEntry `xml:"Data"`
}

type windowsXMLEntry struct {
	Name  string `xml:"Name,attr"`
	Value string `xml:",chardata"`
}

type windowsFallbackSpec struct {
	key           string
	pattern       string
	alias         string
	pairDelimiter string
	kvDelimiter   string
	match         string
	jsonSection   string
	jsonKey       string
}

var windowsExportFallbacks = map[string][]windowsFallbackSpec{
	"@timestamp": {
		{key: "Date", kvDelimiter: ":", pairDelimiter: "\n"},
	},
	"event.provider": {
		{key: "Source", kvDelimiter: ":", pairDelimiter: "\n"},
	},
	"event.code": {
		{key: "Event ID", kvDelimiter: ":", pairDelimiter: "\n"},
	},
	"event.type": {
		{key: "Event Type", kvDelimiter: ":", pairDelimiter: "\n"},
	},
	"event.action": {
		{key: "Task Category", kvDelimiter: ":", pairDelimiter: "\n"},
	},
	"event.reason": {
		{key: "Keywords", kvDelimiter: ":", pairDelimiter: "\n"},
	},
	"event.outcome": {
		{key: "Keywords", kvDelimiter: ":", pairDelimiter: "\n"},
	},
	"host.name": {
		{key: "Computer", kvDelimiter: ":", pairDelimiter: "\n"},
	},
	"winlog.record_id": {
		{key: "Record Number", kvDelimiter: ":", pairDelimiter: "\n"},
	},
	"log.file.name": {
		{key: "Log Name", kvDelimiter: ":", pairDelimiter: "\n"},
	},
	"log.level": {
		{key: "Level", kvDelimiter: ":", pairDelimiter: "\n"},
	},
	"user.name": {
		{key: "User", kvDelimiter: ":", pairDelimiter: "\n"},
	},
	"message": {
		{key: "Description", kvDelimiter: ":", pairDelimiter: "\n"},
	},
	"ocsf.actor.user.id": {
		{jsonSection: "Subject", jsonKey: "Security ID"},
	},
	"ocsf.actor.user.name": {
		{jsonSection: "Subject", jsonKey: "Account Name"},
	},
	"ocsf.actor.user.domain": {
		{jsonSection: "Subject", jsonKey: "Account Domain"},
	},
	"ocsf.authentication.session_id": {
		{jsonSection: "Subject", jsonKey: "Logon ID"},
	},
	"ocsf.target.user.id": {
		{jsonSection: "New Logon", jsonKey: "Security ID"},
	},
	"ocsf.target.user.name": {
		{jsonSection: "New Logon", jsonKey: "Account Name"},
	},
	"ocsf.target.user.domain": {
		{jsonSection: "New Logon", jsonKey: "Account Domain"},
	},
	"ocsf.authentication.logon_id": {
		{jsonSection: "New Logon", jsonKey: "Logon ID"},
	},
	"ocsf.authentication.linked_logon_id": {
		{jsonSection: "New Logon", jsonKey: "Linked Logon ID"},
	},
	"ocsf.authentication.logon_guid": {
		{jsonSection: "New Logon", jsonKey: "Logon GUID"},
	},
	"ocsf.authentication.logon_type": {
		{jsonSection: "Logon Information", jsonKey: "Logon Type"},
	},
	"ocsf.process.id": {
		{jsonSection: "Process Information", jsonKey: "Process ID"},
	},
	"ocsf.process.name": {
		{jsonSection: "Process Information", jsonKey: "Process Name"},
	},
	"ocsf.network.workstation": {
		{jsonSection: "Network Information", jsonKey: "Workstation Name"},
	},
	"ocsf.src.ip": {
		{jsonSection: "Network Information", jsonKey: "Source Network Address"},
	},
	"ocsf.src.port": {
		{jsonSection: "Network Information", jsonKey: "Source Port"},
	},
	"client.address": {
		{jsonSection: "Network Information", jsonKey: "Source Network Address"},
	},
	"client.port": {
		{jsonSection: "Network Information", jsonKey: "Source Port"},
	},
}

func ottlMapAccessor(key string) string {
	escaped := strings.ReplaceAll(key, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return fmt.Sprintf(`["%s"]`, escaped)
}

func buildWindowsFallbackStatements(field string, specs []windowsFallbackSpec, detectorPattern string) []string {
	var stmts []string
	for _, spec := range specs {
		stmt := buildWindowsFallbackStatement(field, spec, detectorPattern)
		if stmt != "" {
			stmts = append(stmts, stmt)
		}
	}
	return stmts
}

func buildWindowsFallbackStatement(field string, spec windowsFallbackSpec, detectorPattern string) string {
	conditions := []string{
		fmt.Sprintf(`attributes["%s"] == nil`, field),
	}
	var expr string
	if spec.jsonSection != "" && spec.jsonKey != "" {
		expr = windowsJSONSectionAccessor(spec.jsonSection, spec.jsonKey)
		conditions = append(conditions,
			`attributes["windows.event_json"] != nil`,
			fmt.Sprintf(`%s != nil`, expr),
		)
	} else if spec.pattern != "" {
		alias := spec.alias
		if alias == "" {
			alias = sanitizeAlias(field)
		}
		expr = fmt.Sprintf(`ExtractPatterns(body, "%s")["%s"]`, escapeRegexPattern(spec.pattern), alias)
		matchPattern := spec.match
		if matchPattern == "" {
			matchPattern = spec.pattern
		}
		conditions = append(conditions, fmt.Sprintf(`IsMatch(body, %s)`, ottlStringLiteral(matchPattern)))
	} else if spec.key != "" {
		kvDelimiter := spec.kvDelimiter
		if kvDelimiter == "" {
			kvDelimiter = "="
		}
		pairDelimiter := spec.pairDelimiter
		if pairDelimiter == "" {
			pairDelimiter = "\n"
		}
		expr = fmt.Sprintf(`ParseKeyValue(body, %s, %s)%s`,
			ottlStringLiteral(kvDelimiter),
			ottlStringLiteral(pairDelimiter),
			ottlMapAccessor(spec.key),
		)
		matchPattern := spec.match
		if matchPattern == "" {
			matchPattern = fmt.Sprintf(`(?m)^\s*%s\s*%s`, regexp.QuoteMeta(spec.key), regexp.QuoteMeta(kvDelimiter))
		}
		conditions = append(conditions,
			fmt.Sprintf(`IsMatch(body, %s)`, ottlStringLiteral(matchPattern)),
			fmt.Sprintf(`%s != nil`, expr),
		)
	} else {
		return ""
	}
	if detectorPattern != "" {
		conditions = append(conditions, fmt.Sprintf(`IsMatch(body, %s)`, ottlStringLiteral(detectorPattern)))
	}
	return fmt.Sprintf(`set(attributes["%s"], %s) where %s`, field, expr, strings.Join(conditions, " and "))
}

func buildWindowsXMLStatements(detectorPattern string) []string {
	var statements []string
	matchCond := fmt.Sprintf(`IsMatch(body, %s)`, ottlStringLiteral(`(?s)(^|\n)<Event.*`))
	parseExpr := `ParseSimplifiedXML(ConvertAttributesToElementsXML(body))`
	statements = append(statements, fmt.Sprintf(`set(cache["windows_xml_cache"], %s) where %s`, parseExpr, matchCond))
	cacheInitConds := []string{
		`cache["windows_xml_cache"] != nil`,
		matchCond,
	}
	statements = append(statements, fmt.Sprintf(`set(cache["windows_xml_event_data"], ParseJSON("{}")) where %s`, strings.Join(cacheInitConds, " and ")))
	datasetConds := []string{
		`attributes["event.dataset"] == nil`,
		`cache["windows_xml_cache"] != nil`,
		matchCond,
	}
	statements = append(statements, fmt.Sprintf(`set(attributes["event.dataset"], "windows_xml_event") where %s`, strings.Join(datasetConds, " and ")))
	statements = append(statements, windowsXMLSystemStatements(matchCond)...)
	statements = append(statements, windowsXMLEventDataCacheStatements(matchCond)...)
	statements = append(statements, windowsXMLEventDataStatements(matchCond)...)
	return statements
}

func windowsXMLSystemStatements(matchCond string) []string {
	var statements []string
	for field, paths := range windowsXMLSystemFieldPaths {
		for _, path := range paths {
			valueExpr := xmlPathExpr(path)
			conditions := []string{
				fmt.Sprintf(`attributes["%s"] == nil`, field),
				`cache["windows_xml_cache"] != nil`,
				fmt.Sprintf(`%s != nil`, valueExpr),
				matchCond,
			}
			statement := fmt.Sprintf(`set(attributes["%s"], %s) where %s`, field, valueExpr, strings.Join(conditions, " and "))
			statements = append(statements, statement)
		}
	}
	return statements
}

func windowsXMLEventDataStatements(matchCond string) []string {
	var statements []string
	for _, spec := range windowsXMLEventDataFieldSpecs {
		valueExpr := fmt.Sprintf(`cache["windows_xml_event_data"]["%s"]["%s"]`,
			strings.ReplaceAll(spec.Name, `"`, `\"`),
			strings.ReplaceAll(spec.ValueKey, `"`, `\"`),
		)
		conditions := []string{
			fmt.Sprintf(`attributes["%s"] == nil`, spec.Field),
			`cache["windows_xml_event_data"] != nil`,
			fmt.Sprintf(`cache["windows_xml_event_data"]["%s"] != nil`, strings.ReplaceAll(spec.Name, `"`, `\"`)),
			fmt.Sprintf(`%s != nil`, valueExpr),
			matchCond,
		}
		statement := fmt.Sprintf(`set(attributes["%s"], %s) where %s`, spec.Field, valueExpr, strings.Join(conditions, " and "))
		statements = append(statements, statement)
	}
	return statements
}

func windowsXMLEventDataCacheStatements(matchCond string) []string {
	var statements []string
	base := []string{"Event", "EventData", "Data"}
	for idx := 0; idx <= windowsXMLEventDataMaxIndex; idx++ {
		entryExpr := xmlArrayPathExpr(base, idx)
		nameExpr := xmlArrayPathExpr(base, idx, "Name")
		conditions := []string{
			`cache["windows_xml_cache"] != nil`,
			`cache["windows_xml_event_data"] != nil`,
			fmt.Sprintf(`%s != nil`, nameExpr),
			fmt.Sprintf(`%s != nil`, entryExpr),
			matchCond,
		}
		statement := fmt.Sprintf(`set(cache["windows_xml_event_data"][%s], %s) where %s`, nameExpr, entryExpr, strings.Join(conditions, " and "))
		statements = append(statements, statement)
	}
	return statements
}

func buildWindowsJSONStatements(detectorPattern string) []string {
	var statements []string
	matchCond := ""
	parseConds := []string{`ParseJSON(body) != nil`, `IsMap(ParseJSON(body))`}
	if detectorPattern != "" {
		matchCond = fmt.Sprintf(`IsMatch(body, %s)`, ottlStringLiteral(detectorPattern))
		parseConds = append(parseConds, matchCond)
	}
	statements = append(statements, fmt.Sprintf(`set(cache["windows_json_cache"], ParseJSON(body)) where %s`, strings.Join(parseConds, " and ")))
	cacheConds := []string{`cache["windows_json_cache"] != nil`}
	if matchCond != "" {
		cacheConds = append(cacheConds, matchCond)
	}
	datasetConds := append([]string{`attributes["event.dataset"] == nil`}, cacheConds...)
	statements = append(statements, fmt.Sprintf(`set(attributes["event.dataset"], "windows_json_event") where %s`, strings.Join(datasetConds, " and ")))
	eventJSONConds := append([]string{`attributes["windows.event_json"] == nil`}, cacheConds...)
	statements = append(statements, fmt.Sprintf(`set(attributes["windows.event_json"], body) where %s`, strings.Join(eventJSONConds, " and ")))
	statements = append(statements, windowsJSONSystemStatements(matchCond)...)
	statements = append(statements, windowsJSONEventDataStatements(matchCond)...)
	statements = append(statements, windowsJSONMessageStatements(matchCond)...)
	return statements
}

func windowsJSONSystemStatements(matchCond string) []string {
	var statements []string
	for field, paths := range windowsJSONSystemFieldPaths {
		for _, path := range paths {
			valueExpr := jsonPathExpr(path)
			conditions := []string{
				fmt.Sprintf(`attributes["%s"] == nil`, field),
				`cache["windows_json_cache"] != nil`,
				fmt.Sprintf(`%s != nil`, valueExpr),
			}
			if matchCond != "" {
				conditions = append(conditions, matchCond)
			}
			statement := fmt.Sprintf(`set(attributes["%s"], %s) where %s`, field, valueExpr, strings.Join(conditions, " and "))
			statements = append(statements, statement)
		}
	}
	return statements
}

func windowsJSONEventDataStatements(matchCond string) []string {
	var statements []string
	for _, spec := range windowsXMLEventDataFieldSpecs {
		valueExpr := jsonPathExpr([]string{"EventData", spec.Name})
		conditions := []string{
			fmt.Sprintf(`attributes["%s"] == nil`, spec.Field),
			`cache["windows_json_cache"] != nil`,
			`cache["windows_json_cache"]["EventData"] != nil`,
			fmt.Sprintf(`%s != nil`, valueExpr),
		}
		if matchCond != "" {
			conditions = append(conditions, matchCond)
		}
		statement := fmt.Sprintf(`set(attributes["%s"], %s) where %s`, spec.Field, valueExpr, strings.Join(conditions, " and "))
		statements = append(statements, statement)
	}
	return statements
}

func windowsJSONMessageStatements(matchCond string) []string {
	var statements []string
	for _, path := range windowsJSONMessagePaths {
		valueExpr := jsonPathExpr(path)
		conditions := []string{
			`attributes["message"] == nil`,
			`cache["windows_json_cache"] != nil`,
			fmt.Sprintf(`%s != nil`, valueExpr),
		}
		if matchCond != "" {
			conditions = append(conditions, matchCond)
		}
		statement := fmt.Sprintf(`set(attributes["message"], %s) where %s`, valueExpr, strings.Join(conditions, " and "))
		statements = append(statements, statement)
	}
	return statements
}

func xmlPathExpr(path []string) string {
	expr := `cache["windows_xml_cache"]`
	for _, comp := range path {
		expr += fmt.Sprintf(`["%s"]`, strings.ReplaceAll(comp, `"`, `\"`))
	}
	return expr
}

func jsonPathExpr(path []string) string {
	expr := `cache["windows_json_cache"]`
	for _, comp := range path {
		if strings.HasPrefix(comp, "#") {
			expr += fmt.Sprintf("[%s]", strings.TrimPrefix(comp, "#"))
			continue
		}
		expr += fmt.Sprintf(`["%s"]`, strings.ReplaceAll(comp, `"`, `\"`))
	}
	return expr
}

func xmlArrayPathExpr(base []string, idx int, tail ...string) string {
	expr := xmlPathExpr(base)
	expr += fmt.Sprintf("[%d]", idx)
	for _, comp := range tail {
		expr += fmt.Sprintf(`["%s"]`, strings.ReplaceAll(comp, `"`, `\"`))
	}
	return expr
}

func windowsJSONSectionAccessor(section, key string) string {
	if section == "" || key == "" {
		return `nil`
	}
	sectionLit := strconv.Quote(section)
	keyLit := strconv.Quote(key)
	return fmt.Sprintf(`ParseJSON(attributes["windows.event_json"])["sections"][%s][%s]`, sectionLit, keyLit)
}

func copyStringMap(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		key := strings.TrimSpace(k)
		if key == "" {
			continue
		}
		dst[key] = strings.TrimSpace(v)
	}
	if len(dst) == 0 {
		return nil
	}
	return dst
}

func marshalWindowsEventJSON(header map[string]string, sections map[string]map[string]string) string {
	payload := make(map[string]interface{}, 2)
	if len(header) > 0 {
		payload["header"] = header
	}
	if len(sections) > 0 {
		payload["sections"] = sections
	}
	if len(payload) == 0 {
		return ""
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	return string(data)
}

func fillWindowsKVSummary(attrs map[string]string, header map[string]string, sections map[string]map[string]string) {
	if attrs == nil {
		return
	}
	payload := make(map[string]interface{})
	if len(header) > 0 {
		payload["header"] = header
	}
	if len(sections) > 0 {
		payload["sections"] = sections
	}
	if len(payload) == 0 {
		return
	}
	bytes, err := json.Marshal(payload)
	if err != nil {
		return
	}
	attrs["windows.kv"] = string(bytes)
}

var windowsXMLSectionMap = map[string]struct {
	section string
	key     string
}{
	"SubjectUserSid":    {"Subject", "Security ID"},
	"SubjectUserName":   {"Subject", "Account Name"},
	"SubjectDomainName": {"Subject", "Account Domain"},
	"SubjectLogonId":    {"Subject", "Logon ID"},
	"TargetUserSid":     {"New Logon", "Security ID"},
	"TargetUserName":    {"New Logon", "Account Name"},
	"TargetDomainName":  {"New Logon", "Account Domain"},
	"TargetLogonId":     {"New Logon", "Logon ID"},
	"TargetLogonGuid":   {"New Logon", "Logon GUID"},
	"LogonGuid":         {"New Logon", "Logon GUID"},
	"LogonType":         {"Logon Information", "Logon Type"},
	"IpAddress":         {"Network Information", "Source Network Address"},
	"IpPort":            {"Network Information", "Source Port"},
	"WorkstationName":   {"Network Information", "Workstation Name"},
	"ProcessName":       {"Process Information", "Process Name"},
	"ProcessId":         {"Process Information", "Process ID"},
}

var windowsXMLNamespaceRegex = regexp.MustCompile(`\sxmlns(:\w+)?="[^"]*"`)

var windowsXMLSystemFieldPaths = map[string][][]string{
	"@timestamp":        {{"Event", "System", "TimeCreated", "SystemTime"}},
	"event.provider":    {{"Event", "System", "Provider", "Name"}},
	"event.code":        {{"Event", "System", "EventID"}},
	"event.type":        {{"Event", "System", "Task"}},
	"event.action":      {{"Event", "System", "Task"}},
	"event.reason":      {{"Event", "System", "Keywords"}},
	"host.name":         {{"Event", "System", "Computer"}},
	"log.file.name":     {{"Event", "System", "Channel"}},
	"log.record_id":     {{"Event", "System", "EventRecordID"}},
	"log.level":         {{"Event", "System", "Level"}},
	"process.pid":       {{"Event", "System", "Execution", "ProcessID"}},
	"process.thread.id": {{"Event", "System", "Execution", "ThreadID"}},
}

var windowsJSONSystemFieldPaths = map[string][][]string{
	"@timestamp":     {{"TimeCreated"}},
	"event.provider": {{"ProviderName"}},
	"event.code":     {{"EventID"}},
	"event.action":   {{"Task"}},
	"event.type":     {{"Task"}},
	"host.name":      {{"Computer"}},
	"log.file.name":  {{"Channel"}},
	"log.level":      {{"Level"}},
	"event.reason":   {{"Keywords"}, {"Keywords", "#0"}},
}

var windowsJSONMessagePaths = [][]string{
	{"EventData", "Message"},
	{"Message"},
}

type windowsXMLEventDataFieldSpec struct {
	Field    string
	Name     string
	ValueKey string
}

var windowsXMLEventDataFieldSpecs = []windowsXMLEventDataFieldSpec{
	{Field: "ocsf.actor.user.id", Name: "SubjectUserSid", ValueKey: "content"},
	{Field: "ocsf.actor.user.name", Name: "SubjectUserName", ValueKey: "content"},
	{Field: "ocsf.actor.user.domain", Name: "SubjectDomainName", ValueKey: "content"},
	{Field: "ocsf.target.user.id", Name: "TargetUserSid", ValueKey: "content"},
	{Field: "ocsf.target.user.name", Name: "TargetUserName", ValueKey: "content"},
	{Field: "ocsf.target.user.domain", Name: "TargetDomainName", ValueKey: "content"},
	{Field: "ocsf.authentication.logon_type", Name: "LogonType", ValueKey: "content"},
	{Field: "client.address", Name: "IpAddress", ValueKey: "content"},
	{Field: "ocsf.src.ip", Name: "IpAddress", ValueKey: "content"},
	{Field: "client.port", Name: "IpPort", ValueKey: "content"},
	{Field: "ocsf.src.port", Name: "IpPort", ValueKey: "content"},
	{Field: "ocsf.network.workstation", Name: "WorkstationName", ValueKey: "content"},
	{Field: "user.name", Name: "TargetUserName", ValueKey: "content"},
	{Field: "user.domain", Name: "TargetDomainName", ValueKey: "content"},
	{Field: "process.executable.name", Name: "FaultingApplicationName", ValueKey: "content"},
	{Field: "module.name", Name: "FaultingModuleName", ValueKey: "content"},
	{Field: "error.code", Name: "ExceptionCode", ValueKey: "content"},
	{Field: "error.stacktrace", Name: "FaultOffset", ValueKey: "content"},
	{Field: "process.pid", Name: "ProcessId", ValueKey: "content"},
}

const windowsXMLEventDataMaxIndex = 64

var ocsfTypeDefaults = map[LogType]ocsfDescriptor{
	LogTypeWindows:      {className: "Authentication", category: "Identity & Access Management", eventType: "Logon"},
	LogTypeWindowsXML:   {className: "Authentication", category: "Identity & Access Management", eventType: "Logon"},
	LogTypeWindowsJSON:  {className: "Authentication", category: "Identity & Access Management", eventType: "Logon"},
	LogTypeCEF:          {className: "Detection", category: "Threat Detection", eventType: "Alert"},
	LogTypeCSVFirewall:  {className: "Network Activity", category: "Network", eventType: "Traffic"},
	LogTypeDNSEvent:     {className: "Network Activity", category: "Network", eventType: "DNS"},
	LogTypeDNSResolver:  {className: "Network Activity", category: "Network", eventType: "DNS"},
	LogTypeHTTPAccess:   {className: "HTTP Activity", category: "Web", eventType: "HTTP"},
	LogTypeNginxIngress: {className: "HTTP Activity", category: "Web", eventType: "HTTP"},
	LogTypeClickHouse:   {className: "Database Activity", category: "Application", eventType: "Query"},
	LogTypeFluentBit:    {className: "Log Activity", category: "Application", eventType: "Log"},
	LogTypeSyslog:       {className: "Log Activity", category: "Operations", eventType: "Log"},
	LogTypeJSON:         {className: "Log Activity", category: "Application", eventType: "Log"},
	LogTypeKubernetes:   {className: "Platform Activity", category: "Application", eventType: "Kubernetes"},
	LogTypeJava:         {className: "Application Activity", category: "Application", eventType: "Application"},
	LogTypeSecurity:     {className: "Detection", category: "Threat Detection", eventType: "Alert"},
	LogTypeObjectStore:  {className: "Object Storage Activity", category: "Application", eventType: "Storage"},
	LogTypeHTTPClient:   {className: "HTTP Activity", category: "Web", eventType: "HTTP"},
	LogTypeBigtable:     {className: "Database Activity", category: "Application", eventType: "Query"},
	LogTypeCMS:          {className: "Content Management", category: "Application", eventType: "Policy"},
	LogTypeCiscoIOS:     {className: "Network Activity", category: "Network", eventType: "Interface State"},
	LogTypeApacheError:  {className: "Application Activity", category: "Application", eventType: "HTTP"},
	LogTypeGoAPI:        {className: "Application Activity", category: "Application", eventType: "API"},
	LogTypeLEEF:         {className: "Log Activity", category: "Operations", eventType: "Log"},
	LogTypeUnknown:      {className: "Log Activity", category: "Application", eventType: "Log"},
}

var keySanitizer = strings.NewReplacer(
	"@", "",
	"-", "_",
	" ", "_",
	".", "_",
	"/", "_",
	":", "_",
)

var attributeAliasSource = map[string]string{
	"timestamp":                   "@timestamp",
	"Timestamp":                   "@timestamp",
	"EventTime":                   "@timestamp",
	"ts":                          "@timestamp",
	"time":                        "@timestamp",
	"Date":                        "@timestamp",
	"severity":                    "log.level",
	"Level":                       "log.level",
	"level":                       "log.level",
	"log.level":                   "log.level",
	"host":                        "host.name",
	"hostname":                    "host.name",
	"Computer":                    "host.name",
	"process":                     "process.name",
	"Process":                     "process.name",
	"pid":                         "process.pid",
	"PID":                         "process.pid",
	"thread.id":                   "process.thread.id",
	"http.route":                  "url.path",
	"http.request.header.referer": "http.request.referrer",
	"http.response.body.size":     "http.response.body.bytes",
	"network.protocol.name":       "network.protocol",
	"network.protocol.version":    "http.version",
	"http.request.flavor":         "http.version",
	"enduser.id":                  "user.name",
	"enduser.name":                "user.name",
	"user":                        "user.name",
	"event_id":                    "event.code",
	"Event ID":                    "event.code",
	"Task Category":               "event.action",
	"task_category":               "event.action",
	"Keywords":                    "event.reason",
	"description":                 "message",
	"Description":                 "message",
	"result":                      "event.outcome",
	"status":                      "event.outcome",
	"QName":                       "dns.question.name",
	"RCode":                       "dns.response_code",
	"RData":                       "dns.answers.data",
	"QType":                       "dns.question.type",
	"QIP":                         "client.address",
	"QPort":                       "client.port",
	"RIP":                         "server.address",
	"RPort":                       "server.port",
	"Protocol":                    "network.transport",
	"dns.rcode":                   "dns.response_code",
	"dns.flags":                   "dns.header_flags",
	"dns.response.size":           "network.bytes",
	"confidence":                  "threat.indicator.confidence",
	"Confidence":                  "threat.indicator.confidence",
	"Device":                      "observer.name",
	"Country":                     "observer.geo.country_name",
	"Network":                     "network.name",
	"MacAddress":                  "observer.mac",
	"OSVersion":                   "observer.os.version",
	"FeedName":                    "threat.feed.name",
	"PolicyName":                  "rule.name",
	"User":                        "user.name",
	"event.original_message":      "event.original",
	"syslog.priority":             "log.syslog.priority",
	"log.source":                  "log.logger",
	"service":                     "service.name",
	"Service":                     "service.name",
	"firewall.action":             "event.action",
	"Security ID":                 "user.id",
	"Account Name":                "user.name",
}

func jsonKeyForField(field string) string {
	if key, ok := canonicalJSONKeys[field]; ok && key != "" {
		return key
	}
	if override, ok := canonicalJSONOverrides[field]; ok {
		for _, candidate := range strings.Split(override, ",") {
			candidate = strings.TrimSpace(candidate)
			if candidate != "" {
				canonicalJSONKeys[field] = candidate
				return candidate
			}
		}
	}
	var candidates []string
	field = strings.TrimSpace(field)
	if field == "" {
		return ""
	}
	if idx := strings.LastIndex(field, "."); idx != -1 && idx+1 < len(field) {
		candidates = append(candidates, field[idx+1:])
	}
	for raw, target := range attributeAliasSource {
		if strings.TrimSpace(target) == field {
			candidates = append(candidates, strings.TrimSpace(raw))
		}
	}
	candidates = append(candidates, field)
	for _, candidate := range candidates {
		if candidate != "" {
			canonicalJSONKeys[field] = candidate
			return candidate
		}
	}
	canonicalJSONKeys[field] = field
	return field
}

// Analyze inspects the provided log payload and returns structured insights.
func Analyze(sampleID string, payload []byte) (*Result, error) {
	lines := splitLines(payload)
	if len(lines) == 0 {
		return &Result{}, nil
	}

	var (
		records               []Record
		fieldSet              = map[string]struct{}{}
		detectedTypes         = map[LogType]struct{}{}
		notes                 []string
		httpStatusCount       = map[string]int{}
		httpSizeSum           = map[string]float64{}
		jsonLevelCount        = map[string]int{}
		jsonServiceCnt        = map[string]int{}
		syslogProcCount       = map[string]int{}
		goAPILatencySum       = map[string]float64{}
		goAPILatencyCount     = map[string]int{}
		cloudTrailActionCount = map[string]int{}
		windowsSource         = map[string]int{}
		fieldOrigins          = map[string]map[LogType]struct{}{}
	)

	detectorCtx := &detectorContext{
		httpStatusCount:       httpStatusCount,
		httpSizeSum:           httpSizeSum,
		jsonLevelCount:        jsonLevelCount,
		jsonServiceCnt:        jsonServiceCnt,
		syslogProcCount:       syslogProcCount,
		goAPILatencySum:       goAPILatencySum,
		goAPILatencyCnt:       goAPILatencyCount,
		cloudTrailActionCount: cloudTrailActionCount,
		notes:                 &notes,
	}

	recordLimit := 120 // keep outputs reasonable for the SPA table
	for idx := 0; idx < len(lines); idx++ {
		rawLine := lines[idx]
		trimmedLine := strings.TrimSpace(rawLine)
		if trimmedLine == "" {
			continue
		}

		if rec, consumed := tryParseMultilineJSON(lines, idx, detectorCtx); rec != nil {
			idx += consumed - 1
			normalizeRecordAttributes(rec)
			records = append(records, *rec)
			markFieldSet(fieldSet, rec.Attributes)
			trackFieldOrigins(fieldOrigins, rec.Attributes, rec.Type)
			detectedTypes[rec.Type] = struct{}{}
			if isWindowsLogType(rec.Type) {
				if src := rec.Attributes["event.provider"]; src != "" {
					windowsSource[src]++
				}
			}
			if rec.Type == LogTypeFluentBit {
				if svc := rec.Attributes["service.name"]; svc != "" {
					jsonServiceCnt[svc]++
				} else if logger := rec.Attributes["log.logger"]; logger != "" {
					jsonServiceCnt[logger]++
				}
			}
			continue
		}

		if looksLikeWindowsXMLStart(trimmedLine) {
			winRecord, consumed := parseWindowsXMLEvent(lines[idx:])
			idx += consumed - 1
			if winRecord != nil {
				normalizeRecordAttributes(winRecord)
				records = append(records, *winRecord)
				markFieldSet(fieldSet, winRecord.Attributes)
				trackFieldOrigins(fieldOrigins, winRecord.Attributes, winRecord.Type)
				detectedTypes[winRecord.Type] = struct{}{}
				if src := winRecord.Attributes["event.provider"]; src != "" && isWindowsLogType(winRecord.Type) {
					windowsSource[src]++
				}
				continue
			}
		}

		if looksLikeWindowsExportStart(trimmedLine) {
			winRecord, consumed := parseWindowsExportEvent(lines[idx:])
			idx += consumed - 1
			if winRecord != nil {
				normalizeRecordAttributes(winRecord)
				records = append(records, *winRecord)
				markFieldSet(fieldSet, winRecord.Attributes)
				trackFieldOrigins(fieldOrigins, winRecord.Attributes, winRecord.Type)
				detectedTypes[winRecord.Type] = struct{}{}
				if src := winRecord.Attributes["event.provider"]; src != "" && isWindowsLogType(winRecord.Type) {
					windowsSource[src]++
				}
				continue
			}
		}

		if looksLikeWindowsStart(trimmedLine) {
			winRecord, consumed := parseWindowsEvent(lines[idx:])
			idx += consumed - 1
			if winRecord != nil {
				normalizeRecordAttributes(winRecord)
				records = append(records, *winRecord)
				markFieldSet(fieldSet, winRecord.Attributes)
				trackFieldOrigins(fieldOrigins, winRecord.Attributes, winRecord.Type)
				detectedTypes[winRecord.Type] = struct{}{}
				if src := winRecord.Attributes["event.provider"]; src != "" && isWindowsLogType(winRecord.Type) {
					windowsSource[src]++
				}
			}
			continue
		}

		detectorCtx.lineIndex = idx + 1
		if rec := runDetectors(rawLine, detectorCtx); rec != nil {
			normalizeRecordAttributes(rec)
			records = append(records, *rec)
			markFieldSet(fieldSet, rec.Attributes)
			trackFieldOrigins(fieldOrigins, rec.Attributes, rec.Type)
			detectedTypes[rec.Type] = struct{}{}
			if isWindowsLogType(rec.Type) {
				if src := rec.Attributes["event.provider"]; src != "" {
					windowsSource[src]++
				}
			}
			if rec.Type == LogTypeFluentBit {
				if svc := rec.Attributes["service.name"]; svc != "" {
					jsonServiceCnt[svc]++
				} else if logger := rec.Attributes["log.logger"]; logger != "" {
					jsonServiceCnt[logger]++
				}
			}
			continue
		}

		// Default fallback record.
		record := Record{
			Raw:        rawLine,
			Type:       LogTypeUnknown,
			Attributes: map[string]string{"message": rawLine},
		}
		normalizeRecordAttributes(&record)
		records = append(records, record)
		markFieldSet(fieldSet, record.Attributes)
		trackFieldOrigins(fieldOrigins, record.Attributes, LogTypeUnknown)
		detectedTypes[LogTypeUnknown] = struct{}{}
	}

	if len(records) > recordLimit {
		notes = append(notes, fmt.Sprintf("only showing first %d parsed records", recordLimit))
		records = records[:recordLimit]
	}

	typeRationales := buildTypeRationales(records)
	typePatterns := buildTypePatterns(detectedTypes)

	result := &Result{
		Records:        records,
		OCSFRecords:    buildOCSFRecords(records),
		MetricHints:    assembleMetricHints(httpStatusCount, httpSizeSum, jsonLevelCount, jsonServiceCnt, syslogProcCount, windowsSource, goAPILatencyCount, goAPILatencySum, cloudTrailActionCount),
		DetectedTypes:  collapseTypeSet(detectedTypes),
		TypePatterns:   typePatterns,
		FieldCatalog:   sortedKeys(fieldSet),
		Notes:          notes,
		FieldOrigins:   summarizeFieldOrigins(fieldOrigins),
		TypeRationales: typeRationales,
	}
	result.Pipeline = buildPipelineBlueprint(sampleID, result)
	result.OCSFPipeline = buildOCSFPipeline(sampleID, result)

	persistNewFields(result.FieldCatalog)

	return result, nil
}

func runDetectors(line string, ctx *detectorContext) *Record {
	for _, spec := range detectorSpecs {
		if spec == nil || spec.Handler == nil {
			continue
		}
		if rec := spec.Handler(line, ctx); rec != nil {
			return rec
		}
	}
	return nil
}

func (ctx *detectorContext) addNote(format string, args ...interface{}) {
	if ctx == nil || ctx.notes == nil {
		return
	}
	*ctx.notes = append(*ctx.notes, fmt.Sprintf(format, args...))
}

func (ctx *detectorContext) updateJSONStats(record *Record) {
	if ctx == nil || record == nil {
		return
	}
	if level := record.Attributes["log.level"]; level != "" {
		ctx.jsonLevelCount[level]++
	} else if level := record.Attributes["level"]; level != "" {
		ctx.jsonLevelCount[level]++
	}
	if svc := record.Attributes["service.name"]; svc != "" {
		ctx.jsonServiceCnt[svc]++
	} else if svc := record.Attributes["service"]; svc != "" {
		ctx.jsonServiceCnt[svc]++
	}
}

func splitLines(payload []byte) []string {
	scanner := bufio.NewScanner(bytes.NewReader(payload))
	lines := make([]string, 0, 256)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	return lines
}

func markFieldSet(set map[string]struct{}, attrs map[string]string) {
	for k := range attrs {
		set[k] = struct{}{}
	}
}

func collapseTypeSet(m map[LogType]struct{}) []LogType {
	types := make([]LogType, 0, len(m))
	for t := range m {
		types = append(types, t)
	}
	sort.Slice(types, func(i, j int) bool { return types[i] < types[j] })
	return types
}

func sortedKeys(m map[string]struct{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func assembleMetricHints(httpCount map[string]int, httpSizes map[string]float64, jsonLevel map[string]int, jsonService map[string]int, syslogProc map[string]int, windowsSource map[string]int, goAPICount map[string]int, goAPISum map[string]float64, cloudTrailActions map[string]int) []MetricCandidate {
	var hints []MetricCandidate

	for label, count := range httpCount {
		attr := map[string]string{}
		for _, part := range strings.Split(label, ",") {
			kv := strings.SplitN(part, "=", 2)
			if len(kv) == 2 {
				attr[kv[0]] = kv[1]
			}
		}
		hints = append(hints, MetricCandidate{
			Name:        "http_requests_total",
			Type:        "counter",
			Description: "Count of HTTP requests grouped by status and method.",
			ForType:     LogTypeHTTPAccess,
			Attributes:  attr,
			SampleValue: float64(count),
		})
		if sum, ok := httpSizes[label]; ok && sum > 0 {
			hints = append(hints, MetricCandidate{
				Name:        "http_response_size_bytes_sum",
				Type:        "counter",
				Unit:        "bytes",
				Description: "Total transferred bytes for responses with matching status and method.",
				ForType:     LogTypeHTTPAccess,
				Attributes:  attr,
				SampleValue: sum,
			})
		}
	}

	for level, count := range jsonLevel {
		hints = append(hints, MetricCandidate{
			Name:        "application_logs_total",
			Type:        "counter",
			Description: "Structured log events grouped by level.",
			ForType:     LogTypeJSON,
			Attributes:  map[string]string{"log.level": level},
			SampleValue: float64(count),
		})
	}

	for svc, count := range jsonService {
		hints = append(hints, MetricCandidate{
			Name:        "service_events_total",
			Type:        "counter",
			Description: "Structured log events grouped by emitting service.",
			ForType:     LogTypeJSON,
			Attributes:  map[string]string{"service.name": svc},
			SampleValue: float64(count),
		})
	}

	for proc, count := range syslogProc {
		hints = append(hints, MetricCandidate{
			Name:        "syslog_events_total",
			Type:        "counter",
			Description: "Syslog events per process name.",
			ForType:     LogTypeSyslog,
			Attributes:  map[string]string{"process.name": proc},
			SampleValue: float64(count),
		})
	}

	for src, count := range windowsSource {
		hints = append(hints, MetricCandidate{
			Name:        "windows_events_total",
			Type:        "counter",
			Description: "Windows event log entries grouped by source.",
			ForType:     LogTypeWindows,
			Attributes:  map[string]string{"event.provider": src},
			SampleValue: float64(count),
		})
	}

	for svc, count := range goAPICount {
		attrs := map[string]string{}
		if svc != "" {
			attrs["service.name"] = svc
		}
		hints = append(hints, MetricCandidate{
			Name:        "go_api_requests_total",
			Type:        "counter",
			Description: "Go API requests counted per service.",
			ForType:     LogTypeGoAPI,
			Attributes:  attrs,
			SampleValue: float64(count),
		})
		if sum := goAPISum[svc]; sum > 0 && count > 0 {
			avg := sum / float64(count)
			hints = append(hints, MetricCandidate{
				Name:        "go_api_request_latency_seconds_avg",
				Type:        "gauge",
				Unit:        "s",
				Description: "Average request latency derived from Go API logs.",
				ForType:     LogTypeGoAPI,
				Attributes:  attrs,
				SampleValue: avg,
			})
		}
	}

	for label, count := range cloudTrailActions {
		parts := strings.SplitN(label, "|", 2)
		action := parts[0]
		outcome := ""
		if len(parts) > 1 {
			outcome = parts[1]
		}
		attrs := map[string]string{}
		if action != "" {
			attrs["event.action"] = action
		}
		if outcome != "" {
			attrs["event.outcome"] = outcome
		}
		hints = append(hints, MetricCandidate{
			Name:        "aws_cloudtrail_events_total",
			Type:        "counter",
			Description: "AWS CloudTrail events grouped by action and outcome.",
			ForType:     LogTypeCloudTrail,
			Attributes:  attrs,
			SampleValue: float64(count),
		})
	}

	sort.Slice(hints, func(i, j int) bool {
		if hints[i].Name == hints[j].Name {
			return hints[i].ForType < hints[j].ForType
		}
		return hints[i].Name < hints[j].Name
	})

	return hints
}

func extractHTTPAttributes(match []string) map[string]string {
	if httpAccessRegex == nil {
		return map[string]string{}
	}
	names := httpAccessRegex.SubexpNames()
	raw := make(map[string]string, len(names))
	for i, name := range names {
		if name == "" {
			continue
		}
		raw[name] = match[i]
	}

	clientAddr := safeValue(raw["ip"])
	method := safeValue(raw["method"])
	path := safeValue(raw["path"])
	user := safeValue(raw["user"])
	ref := safeValue(raw["referrer"])
	agent := safeValue(raw["agent"])
	proto := safeValue(raw["proto"])
	status := safeValue(raw["status"])
	size := sanitizeSize(raw["size"])
	version := parseHTTPVersion(proto)

	attr := map[string]string{
		"client.address":            clientAddr,
		"http.request.method":       method,
		"url.path":                  path,
		"user_agent.original":       agent,
		"http.request.referrer":     ref,
		"http.response.status_code": status,
		"http.response.body.bytes":  size,
		"network.transport":         "tcp",
		"network.protocol":          "http",
		"user.name":                 user,
		"event.dataset":             "http_access",
	}
	if version != "" {
		attr["http.version"] = version
	}

	severity := ""
	if status != "" {
		if code, err := strconv.Atoi(status); err == nil {
			switch {
			case code >= 500:
				severity = "ERROR"
			case code >= 400:
				severity = "WARN"
			default:
				severity = "INFO"
			}
		}
	}
	if severity == "" {
		severity = "INFO"
	}
	attr["log.level"] = severity

	if ts, ok := raw["ts"]; ok {
		if parsed, err := time.Parse("02/Jan/2006:15:04:05 -0700", ts); err == nil {
			attr["@timestamp"] = parsed.UTC().Format(time.RFC3339)
		} else {
			attr["@timestamp"] = ts
		}
	}

	for key, val := range attr {
		if strings.TrimSpace(val) == "" {
			delete(attr, key)
		}
	}

	return attr
}

func extractNginxIngressAttributes(match []string) map[string]string {
	if nginxIngressRegex == nil {
		return map[string]string{}
	}
	names := nginxIngressRegex.SubexpNames()
	raw := make(map[string]string, len(names))
	for i, name := range names {
		if name == "" {
			continue
		}
		if i < len(match) {
			raw[name] = match[i]
		}
	}

	pathFull := safeValue(raw["path"])
	pathOnly := pathFull
	query := ""
	if before, after, hasQuery := strings.Cut(pathFull, "?"); hasQuery {
		pathOnly = before
		query = after
	}

	version := parseHTTPVersion(safeValue(raw["proto"]))
	status := safeValue(raw["status"])
	size := sanitizeSize(raw["size"])
	reqLength := sanitizeSize(raw["req_length"])
	upstreamLength := sanitizeSize(raw["upstream_length"])

	upstreamAddr := safeValue(raw["upstream_addr"])
	upstreamHost := ""
	upstreamPort := ""
	if idx := strings.LastIndex(upstreamAddr, ":"); idx > 0 && idx < len(upstreamAddr)-1 {
		upstreamHost = upstreamAddr[:idx]
		upstreamPort = upstreamAddr[idx+1:]
	}
	upstreamName := strings.TrimSpace(safeValue(raw["upstream_name"]))
	altUpstream := strings.Trim(strings.TrimSpace(safeValue(raw["alt_upstream"])), "[]")

	attr := map[string]string{
		"client.address":                           safeValue(raw["ip"]),
		"http.request.method":                      safeValue(raw["method"]),
		"url.path":                                 pathOnly,
		"url.query":                                query,
		"url.full":                                 pathFull,
		"user_agent.original":                      safeValue(raw["agent"]),
		"http.request.referrer":                    safeValue(raw["referrer"]),
		"http.response.status_code":                status,
		"http.response.body.bytes":                 size,
		"http.request.bytes":                       reqLength,
		"http.request.id":                          safeValue(raw["req_id"]),
		"network.transport":                        "tcp",
		"network.protocol":                         "http",
		"user.name":                                safeValue(raw["user"]),
		"event.dataset":                            "nginx_ingress_access",
		"reverse_proxy.upstream.name":              upstreamName,
		"reverse_proxy.alternative_upstream":       altUpstream,
		"reverse_proxy.upstream.response.bytes":    upstreamLength,
		"reverse_proxy.upstream.response.time_sec": safeValue(raw["upstream_time"]),
		"reverse_proxy.upstream.status_code":       safeValue(raw["upstream_status"]),
	}

	if upstreamHost != "" {
		attr["destination.address"] = upstreamHost
		attr["service.target.address"] = upstreamHost
	}
	if upstreamPort != "" {
		attr["destination.port"] = upstreamPort
		attr["reverse_proxy.upstream.port"] = upstreamPort
	}
	if upstreamName != "" && attr["service.target.name"] == "" {
		attr["service.target.name"] = upstreamName
	}

	if version != "" {
		attr["http.version"] = version
	}

	severity := ""
	if status != "" {
		if code, err := strconv.Atoi(status); err == nil {
			switch {
			case code >= 500:
				severity = "ERROR"
			case code >= 400:
				severity = "WARN"
			default:
				severity = "INFO"
			}
		}
	}
	if severity == "" {
		severity = "INFO"
	}
	attr["log.level"] = severity

	if ts, ok := raw["ts"]; ok {
		if parsed, err := time.Parse("02/Jan/2006:15:04:05 -0700", ts); err == nil {
			attr["@timestamp"] = parsed.UTC().Format(time.RFC3339)
		} else {
			attr["@timestamp"] = ts
		}
	}

	if reqTime := strings.TrimSpace(raw["req_time"]); reqTime != "" {
		if secs, err := strconv.ParseFloat(reqTime, 64); err == nil {
			attr["event.duration"] = fmt.Sprintf("%d", int64(secs*float64(time.Second)))
		} else {
			attr["event.duration"] = reqTime
		}
	}

	for key, val := range attr {
		if strings.TrimSpace(val) == "" {
			delete(attr, key)
		}
	}

	return attr
}

func extractSyslogAttributes(match []string) map[string]string {
	return extractSyslogAttributesWithRegex(syslogRegex, match)
}

func extractSyslogAttributesWithRegex(re *regexp.Regexp, match []string) map[string]string {
	if re == nil || match == nil {
		return nil
	}
	names := re.SubexpNames()
	raw := make(map[string]string, len(names))
	for i, name := range names {
		if name == "" {
			continue
		}
		if i < len(match) {
			raw[name] = match[i]
		}
	}

	host := strings.TrimSpace(raw["host"])
	process := strings.TrimSpace(raw["process"])
	message := strings.TrimSpace(raw["body"])
	if message == "" {
		message = strings.TrimSpace(raw["msg"])
	}
	pid := strings.TrimSpace(raw["pid"])

	tsComposite := strings.TrimSpace(fmt.Sprintf("%s %s %s", raw["tsMon"], raw["tsDay"], raw["tsTime"]))
	if tsComposite == "" {
		tsComposite = strings.TrimSpace(raw["ts"])
	}
	timestamp := tsComposite
	if tsComposite != "" {
		if parsed, err := time.Parse("Jan 2 15:04:05", tsComposite); err == nil {
			now := time.Now()
			parsed = parsed.AddDate(now.Year()-parsed.Year(), 0, 0)
			timestamp = parsed.UTC().Format(time.RFC3339)
		} else if parsed, err := time.Parse(time.RFC3339, tsComposite); err == nil {
			timestamp = parsed.UTC().Format(time.RFC3339)
		}
	}

	severity := deriveSyslogSeverity(message)

	attrs := map[string]string{
		"host.name":    host,
		"process.name": process,
		"message":      message,
		"log.level":    severity,
	}
	if pid != "" {
		attrs["process.pid"] = pid
	}
	if strings.TrimSpace(timestamp) != "" {
		attrs["@timestamp"] = timestamp
	}

	return attrs
}

func detectWindowsSingleLine(line string, ctx *detectorContext) *Record {
	return parseWindowsSingleLine(line)
}

func detectWindowsJSON(line string, ctx *detectorContext) *Record {
	return parseWindowsJSONLine(line)
}

func detectCSVFirewall(line string, ctx *detectorContext) *Record {
	return parseCSVFirewallLog(line)
}

func detectCoreDNS(line string, ctx *detectorContext) *Record {
	if rec := parseCoreDNSWithRegex(line, corednsRegex); rec != nil {
		return rec
	}
	return parseCoreDNSWithRegex(line, dnsResolverRegex)
}

func detectClickHouse(line string, ctx *detectorContext) *Record {
	return parseClickHouseLog(line)
}

func detectCEF(line string, ctx *detectorContext) *Record {
	return parseCEFLog(line)
}

func detectFluentBit(line string, ctx *detectorContext) *Record {
	return parseFluentBitLog(line)
}

func detectInfobloxDNS(line string, ctx *detectorContext) *Record {
	return parseInfobloxDNSLog(line)
}

func detectCiscoIOS(line string, ctx *detectorContext) *Record {
	return parseCiscoIOSLog(line)
}

func detectApacheError(line string, ctx *detectorContext) *Record {
	return parseApacheErrorLog(line)
}

func detectLEEF(line string, ctx *detectorContext) *Record {
	return parseLEEFLog(line)
}

func detectLEEFSyslog(line string, ctx *detectorContext) *Record {
	if leefSyslogRegex == nil {
		return nil
	}
	trimmed := strings.TrimSpace(line)
	match := leefSyslogRegex.FindStringSubmatch(trimmed)
	if match == nil {
		return nil
	}
	groups := matchToMap(leefSyslogRegex, match)
	host := strings.TrimSpace(groups["host"])
	pri := strings.TrimSpace(groups["pri"])
	ts := normalizeBSDTimestamp(groups["ts"])
	payload := strings.TrimSpace(groups["leef"])

	rec := buildLEEFRecord(line, payload, host)
	if rec == nil {
		return nil
	}
	if ts != "" {
		rec.Timestamp = ts
		if rec.Attributes == nil {
			rec.Attributes = map[string]string{}
		}
		rec.Attributes["@timestamp"] = ts
	}
	applySyslogPriority(rec.Attributes, pri)
	return rec
}

func detectLEEFHost(line string, ctx *detectorContext) *Record {
	if leefHostRegex == nil {
		return nil
	}
	match := leefHostRegex.FindStringSubmatch(strings.TrimSpace(line))
	if match == nil {
		return nil
	}
	groups := matchToMap(leefHostRegex, match)
	host := strings.TrimSpace(groups["host"])
	ts := normalizeBSDTimestamp(groups["ts"])
	payload := strings.TrimSpace(groups["leef"])

	rec := buildLEEFRecord(line, payload, host)
	if rec == nil {
		return nil
	}
	if ts != "" {
		rec.Timestamp = ts
		if rec.Attributes == nil {
			rec.Attributes = map[string]string{}
		}
		rec.Attributes["@timestamp"] = ts
	}
	return rec
}

func detectGoAPILog(line string, ctx *detectorContext) *Record {
	if goAPILogRegex == nil {
		return nil
	}
	match := goAPILogRegex.FindStringSubmatch(strings.TrimSpace(line))
	if match == nil {
		return nil
	}
	groups := matchToMap(goAPILogRegex, match)
	timestamp := strings.TrimSpace(groups["timestamp"])
	level := strings.ToUpper(strings.TrimSpace(groups["level"]))
	source := strings.TrimSpace(groups["source"])
	lineNo := strings.TrimSpace(groups["line"])
	body := collapseSpaces(strings.TrimSpace(groups["body"]))

	attrs := map[string]string{
		"event.dataset": "go_api",
	}
	if level != "" {
		attrs["log.level"] = level
	}
	if source != "" {
		attrs["code.filepath"] = source
	}
	if lineNo != "" {
		attrs["code.lineno"] = lineNo
	}

	if specMatch := goAPISpecRegex.FindStringSubmatch(body); specMatch != nil {
		populateGoAPISpecAttributes(specMatch[1], attrs)
		body = collapseSpaces(strings.TrimSpace(strings.Replace(body, specMatch[0], "", 1)))
	}
	serviceName := extractGoAPIService(body)
	if serviceName != "" {
		attrs["service.name"] = serviceName
	}
	if latencyMatch := goAPILatencyRegex.FindStringSubmatch(body); latencyMatch != nil {
		attrs["processing.latency"] = fmt.Sprintf("%s%s", latencyMatch[1], latencyMatch[2])
		if duration, ok := parseGoAPILatency(latencyMatch[1], latencyMatch[2]); ok {
			attrs["event.duration"] = strconv.FormatInt(int64(duration), 10)
			if ctx != nil {
				key := serviceName
				if key == "" {
					key = "unknown"
				}
				ctx.goAPILatencyCnt[key]++
				ctx.goAPILatencySum[key] += duration.Seconds()
			}
		}
		body = collapseSpaces(strings.TrimSpace(strings.Replace(body, latencyMatch[0], "", 1)))
	}

	if body != "" {
		attrs["message"] = body
	}

	if timestamp != "" {
		attrs["@timestamp"] = timestamp
	}

	rec := &Record{
		Raw:        line,
		Type:       LogTypeGoAPI,
		Timestamp:  timestamp,
		Severity:   level,
		Body:       body,
		Attributes: attrs,
	}
	return rec
}

func detectCloudTrail(line string, ctx *detectorContext) *Record {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "{") || !strings.Contains(line, `"eventSource"`) {
		return nil
	}
	rec := detectJSONLine(line, ctx)
	if rec != nil && rec.Type == LogTypeCloudTrail {
		return rec
	}
	return nil
}

func populateGoAPISpecAttributes(spec string, attrs map[string]string) {
	if attrs == nil || spec == "" {
		return
	}
	for _, token := range strings.Fields(spec) {
		parts := strings.SplitN(token, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])
		if key == "" || value == "" {
			continue
		}
		switch key {
		case "uri":
			attrs["http.request.uri"] = value
			if _, exists := attrs["url.path"]; !exists {
				attrs["url.path"] = value
			}
		case "method":
			attrs["http.request.method"] = value
		case "password":
			attrs["auth.password"] = value
		default:
			attrs["spec."+key] = value
		}
	}
}

func parseGoAPILatency(value, unit string) (time.Duration, bool) {
	if value == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, false
	}
	unit = strings.ToLower(unit)
	switch unit {
	case "ms":
		return time.Duration(n) * time.Millisecond, true
	case "s":
		return time.Duration(n) * time.Second, true
	case "us":
		return time.Duration(n) * time.Microsecond, true
	case "ns":
		return time.Duration(n) * time.Nanosecond, true
	default:
		return 0, false
	}
}

func extractGoAPIService(body string) string {
	fields := strings.Fields(body)
	if len(fields) >= 2 && strings.EqualFold(fields[0], "request") {
		return fields[1]
	}
	return ""
}

func collapseSpaces(value string) string {
	if value == "" {
		return ""
	}
	return strings.Join(strings.Fields(value), " ")
}

func buildCloudTrailRecord(payload map[string]interface{}, raw string, ctx *detectorContext) *Record {
	if payload == nil {
		return nil
	}
	eventSource := stringValue(payload["eventSource"])
	if eventSource == "" {
		return nil
	}
	attrs := map[string]string{
		"event.dataset":  "aws.cloudtrail",
		"cloud.provider": "aws",
		"service.name":   eventSource,
		"event.provider": eventSource,
	}
	timestamp := stringValue(payload["eventTime"])
	if timestamp != "" {
		attrs["@timestamp"] = timestamp
	}
	if region := stringValue(payload["awsRegion"]); region != "" {
		attrs["cloud.region"] = region
	}
	if category := stringValue(payload["eventCategory"]); category != "" {
		attrs["event.category"] = strings.ToLower(category)
	}
	if eventType := stringValue(payload["eventType"]); eventType != "" {
		attrs["event.type"] = strings.ToLower(eventType)
	}
	if eventName := stringValue(payload["eventName"]); eventName != "" {
		attrs["event.action"] = eventName
	}
	if eventID := stringValue(payload["eventID"]); eventID != "" {
		attrs["event.id"] = eventID
	}
	if eventVersion := stringValue(payload["eventVersion"]); eventVersion != "" {
		attrs["event.version"] = eventVersion
	}
	if account := stringValue(payload["recipientAccountId"]); account != "" {
		attrs["cloud.account.id"] = account
	}
	if sourceIP := stringValue(payload["sourceIPAddress"]); sourceIP != "" {
		attrs["source.ip"] = sourceIP
	}
	if agent := stringValue(payload["userAgent"]); agent != "" {
		attrs["user_agent.original"] = agent
	}
	if awsRegion := stringValue(payload["awsRegion"]); awsRegion != "" {
		attrs["aws.region"] = awsRegion
	}
	if reqID := stringValue(payload["requestID"]); reqID != "" {
		attrs["aws.request.id"] = reqID
	}
	if resp := mapValue(payload["responseElements"]); resp != nil {
		if outcome := stringValue(resp["ConsoleLogin"]); outcome != "" {
			attrs["event.outcome"] = strings.ToLower(outcome)
		}
	}
	if addl := mapValue(payload["additionalEventData"]); addl != nil {
		if mfaUsed := stringValue(addl["MFAUsed"]); mfaUsed != "" {
			attrs["auth.mfa.result"] = strings.ToLower(mfaUsed)
		}
		if mfaID := stringValue(addl["MFAIdentifier"]); mfaID != "" {
			attrs["auth.mfa.id"] = mfaID
		}
		if loginTo := stringValue(addl["LoginTo"]); loginTo != "" {
			attrs["http.request.referrer"] = loginTo
		}
	}
	if identity := mapValue(payload["userIdentity"]); identity != nil {
		if userName := stringValue(identity["userName"]); userName != "" {
			attrs["user.name"] = userName
		}
		if userType := stringValue(identity["type"]); userType != "" {
			attrs["user.type"] = userType
		}
		if principal := stringValue(identity["principalId"]); principal != "" {
			attrs["user.id"] = principal
		}
		if arn := stringValue(identity["arn"]); arn != "" {
			attrs["user.arn"] = arn
		}
		if acct := stringValue(identity["accountId"]); acct != "" {
			attrs["cloud.account.id"] = acct
		}
	}

	if req := mapValue(payload["requestParameters"]); req != nil {
		setIfEmpty(attrs, "cloud.instance.type", stringValue(req["instanceType"]))
		setIfEmpty(attrs, "aws.ec2.image.id", stringValue(req["imageId"]))
		setIfEmpty(attrs, "aws.s3.bucket.name", stringValue(req["bucketName"]))
		setIfEmpty(attrs, "aws.s3.object.key", stringValue(req["key"]))
		setIfEmpty(attrs, "aws.iam.policy.arn", stringValue(req["policyArn"]))
		setIfEmpty(attrs, "aws.iam.policy.name", stringValue(req["policyName"]))
		setIfEmpty(attrs, "target.user.name", stringValue(req["userName"]))
		setIfEmpty(attrs, "cloud.instance.count.min", stringValue(req["minCount"]))
		setIfEmpty(attrs, "cloud.instance.count.max", stringValue(req["maxCount"]))
		if items, ok := req["instanceIds"].([]interface{}); ok {
			setIfEmpty(attrs, "cloud.instance.id", joinInterfaceStrings(items))
		}
	}

	if resp := mapValue(payload["responseElements"]); resp != nil {
		if instSet := mapValue(resp["instancesSet"]); instSet != nil {
			if items, ok := instSet["items"].([]interface{}); ok {
				if id := extractInstanceIDs(items); id != "" {
					setIfEmpty(attrs, "cloud.instance.id", id)
				}
			}
		}
	}

	if resources, ok := payload["resources"].([]interface{}); ok {
		for _, res := range resources {
			resMap, ok := res.(map[string]interface{})
			if !ok {
				continue
			}
			resType := strings.TrimSpace(stringValue(resMap["type"]))
			resARN := strings.TrimSpace(stringValue(resMap["ARN"]))
			if resARN != "" {
				if resType != "" {
					key := fmt.Sprintf("aws.resource.%s.arn", strings.ToLower(resType))
					setIfEmpty(attrs, key, resARN)
				}
				setIfEmpty(attrs, "aws.resource.arn", resARN)
				if strings.HasPrefix(resType, "AWS::S3::Object") {
					if bucket, object := parseS3Arn(resARN); bucket != "" {
						setIfEmpty(attrs, "aws.s3.bucket.name", bucket)
						setIfEmpty(attrs, "aws.s3.object.key", object)
					}
				}
			}
		}
	}

	if requestID := stringValue(payload["requestID"]); requestID != "" {
		setIfEmpty(attrs, "aws.request.id", requestID)
	}

	message := stringValue(payload["message"])
	if message == "" {
		message = fmt.Sprintf("%s %s", attrs["event.action"], attrs["event.outcome"])
		message = strings.TrimSpace(message)
	}
	if message != "" {
		attrs["message"] = message
	}

	rec := &Record{
		Raw:        raw,
		Type:       LogTypeCloudTrail,
		Timestamp:  attrs["@timestamp"],
		Body:       message,
		Attributes: attrs,
		Severity:   attrs["log.level"],
	}

	if ctx != nil {
		action := attrs["event.action"]
		outcome := attrs["event.outcome"]
		key := fmt.Sprintf("%s|%s", action, outcome)
		if ctx.cloudTrailActionCount == nil {
			ctx.cloudTrailActionCount = make(map[string]int)
		}
		ctx.cloudTrailActionCount[key]++
	}

	return rec
}

func stringValue(val interface{}) string {
	switch v := val.(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		if math.Trunc(v) == v {
			return strconv.FormatInt(int64(v), 10)
		}
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	default:
		return ""
	}
}

func mapValue(val interface{}) map[string]interface{} {
	if val == nil {
		return nil
	}
	if m, ok := val.(map[string]interface{}); ok {
		return m
	}
	return nil
}

func setIfEmpty(attrs map[string]string, key, value string) {
	if attrs == nil || key == "" || value == "" {
		return
	}
	if _, exists := attrs[key]; !exists || attrs[key] == "" {
		attrs[key] = value
	}
}

func joinInterfaceStrings(items []interface{}) string {
	var parts []string
	for _, item := range items {
		if s := stringValue(item); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, ",")
}

func extractInstanceIDs(items []interface{}) string {
	var ids []string
	for _, item := range items {
		if m, ok := item.(map[string]interface{}); ok {
			if id := stringValue(m["instanceId"]); id != "" {
				ids = append(ids, id)
			}
		}
	}
	return strings.Join(ids, ",")
}

func parseS3Arn(arn string) (bucket, object string) {
	const prefix = "arn:aws:s3:::"
	if !strings.HasPrefix(arn, prefix) {
		return "", ""
	}
	path := strings.TrimPrefix(arn, prefix)
	if path == "" {
		return "", ""
	}
	if idx := strings.Index(path, "/"); idx != -1 {
		return path[:idx], path[idx+1:]
	}
	return path, ""
}

func detectKubernetes(line string, ctx *detectorContext) *Record {
	return parseKubernetesEvent(line)
}

func detectJava(line string, ctx *detectorContext) *Record {
	return parseJavaApplicationLog(line)
}

func detectSecurityAlert(line string, ctx *detectorContext) *Record {
	return parseSecurityAlert(line)
}

func detectContentManagement(line string, ctx *detectorContext) *Record {
	return parseContentManagement(line)
}

func detectBigtable(line string, ctx *detectorContext) *Record {
	return parseBigtableConfigLog(line)
}

func detectHTTPResponseError(line string, ctx *detectorContext) *Record {
	return parseHTTPResponseError(line)
}

func detectHTTPAccess(line string, ctx *detectorContext) *Record {
	if httpAccessRegex == nil {
		return nil
	}
	match := httpAccessRegex.FindStringSubmatch(line)
	if match == nil {
		return nil
	}
	attributes := extractHTTPAttributes(match)
	method := attributes["http.request.method"]
	path := attributes["url.path"]
	status := attributes["http.response.status_code"]
	body := strings.TrimSpace(fmt.Sprintf("%s %s -> %s", method, path, status))
	if body == "" {
		body = line
	}
	if ctx != nil {
		labelKey := fmt.Sprintf("http.response.status_code=%s,http.request.method=%s", status, method)
		ctx.httpStatusCount[labelKey]++
		if size, ok := attributes["http.response.body.bytes"]; ok && size != "" {
			if val, err := strconv.ParseFloat(size, 64); err == nil {
				ctx.httpSizeSum[labelKey] += val
			}
		}
	}
	return &Record{
		Raw:        line,
		Type:       LogTypeHTTPAccess,
		Timestamp:  attributes["@timestamp"],
		Severity:   attributes["log.level"],
		Body:       body,
		Attributes: attributes,
	}
}

func detectNginxIngressAccess(line string, ctx *detectorContext) *Record {
	if nginxIngressRegex == nil {
		return nil
	}
	match := nginxIngressRegex.FindStringSubmatch(line)
	// Some payloads arrive with backslash-escaped quotes; normalize and retry.
	if match == nil && strings.Contains(line, `\"`) {
		clean := strings.ReplaceAll(line, `\"`, `"`)
		match = nginxIngressRegex.FindStringSubmatch(clean)
		if match != nil {
			line = clean
		}
	}
	if match == nil {
		return nil
	}
	attributes := extractNginxIngressAttributes(match)
	method := attributes["http.request.method"]
	path := attributes["url.path"]
	status := attributes["http.response.status_code"]
	body := strings.TrimSpace(fmt.Sprintf("%s %s -> %s", method, path, status))
	if body == "" {
		body = line
	}
	if ctx != nil {
		labelKey := fmt.Sprintf("http.response.status_code=%s,http.request.method=%s", status, method)
		ctx.httpStatusCount[labelKey]++
		if size, ok := attributes["http.response.body.bytes"]; ok && size != "" {
			if val, err := strconv.ParseFloat(size, 64); err == nil {
				ctx.httpSizeSum[labelKey] += val
			}
		}
	}
	return &Record{
		Raw:        line,
		Type:       LogTypeNginxIngress,
		Timestamp:  attributes["@timestamp"],
		Severity:   attributes["log.level"],
		Body:       body,
		Attributes: attributes,
	}
}

func detectWindowsHeaderLine(line string, ctx *detectorContext) *Record {
	if strings.HasPrefix(strings.TrimSpace(line), "Log Name:") {
		// Multi-line Windows exports are parsed earlier in Analyze;
		// exposing a detector entry keeps the catalog complete.
	}
	return nil
}

func detectWindowsXML(line string, ctx *detectorContext) *Record {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "<Event") && strings.Contains(trimmed, "</Event>") {
		if rec, _ := parseWindowsXMLEvent([]string{line}); rec != nil {
			return rec
		}
	}
	return nil
}

func detectSyslog(line string, ctx *detectorContext) *Record {
	trimmed, pri := stripSyslogPriority(line)
	if rec := matchSyslogRegex(syslogRegex, trimmed, line, pri, ctx); rec != nil {
		return rec
	}
	if rec := parseSyslogBSD(trimmed, line, pri, ctx); rec != nil {
		return rec
	}
	return nil
}

func detectSyslogExtended(line string, ctx *detectorContext) *Record {
	if syslogExtendedRegex == nil {
		return nil
	}
	trimmed, pri := stripSyslogPriority(line)
	match := syslogExtendedRegex.FindStringSubmatch(trimmed)
	if match == nil {
		return nil
	}
	attributes := extractExtendedSyslogAttributes(match)
	applySyslogPriority(attributes, pri)
	if ctx != nil {
		if proc := attributes["process.name"]; proc != "" {
			ctx.syslogProcCount[proc]++
		}
	}
	return &Record{
		Raw:        line,
		Type:       LogTypeSyslog,
		Timestamp:  attributes["@timestamp"],
		Severity:   attributes["log.level"],
		Body:       attributes["message"],
		Attributes: attributes,
	}
}

func detectSyslogRFC5424(line string, ctx *detectorContext) *Record {
	return parseSyslogRFC5424(line, ctx)
}

func matchSyslogRegex(re *regexp.Regexp, trimmed, raw, pri string, ctx *detectorContext) *Record {
	if re == nil {
		return nil
	}
	match := re.FindStringSubmatch(trimmed)
	if match == nil {
		return nil
	}
	attributes := extractSyslogAttributesWithRegex(re, match)
	applySyslogPriority(attributes, pri)
	if ctx != nil {
		if proc := attributes["process.name"]; proc != "" {
			ctx.syslogProcCount[proc]++
		}
	}
	return &Record{
		Raw:        raw,
		Type:       LogTypeSyslog,
		Timestamp:  attributes["@timestamp"],
		Severity:   attributes["log.level"],
		Body:       attributes["message"],
		Attributes: attributes,
	}
}

func parseSyslogBSD(trimmed, raw, pri string, ctx *detectorContext) *Record {
	if syslogBSDRegex == nil {
		return nil
	}
	match := syslogBSDRegex.FindStringSubmatch(trimmed)
	if match == nil {
		return nil
	}
	groups := matchToMap(syslogBSDRegex, match)
	host := strings.TrimSpace(groups["host"])
	tag := strings.TrimSpace(groups["tag"])
	message := strings.TrimSpace(groups["msg"])
	pid := strings.TrimSpace(groups["pid"])
	timestamp := normalizeBSDTimestamp(groups["ts"])

	attrs := map[string]string{
		"host.name":    host,
		"process.name": tag,
		"message":      message,
		"log.level":    deriveSyslogSeverity(message),
	}
	if pid != "" {
		attrs["process.pid"] = pid
	}
	if timestamp != "" {
		attrs["@timestamp"] = timestamp
	}
	applySyslogPriority(attrs, pri)
	if ctx != nil {
		if tag != "" {
			ctx.syslogProcCount[tag]++
		}
	}
	return &Record{
		Raw:        raw,
		Type:       LogTypeSyslog,
		Timestamp:  attrs["@timestamp"],
		Severity:   attrs["log.level"],
		Body:       attrs["message"],
		Attributes: attrs,
	}
}

func detectJSONLine(line string, ctx *detectorContext) *Record {
	if rec := parseJSONWithFallback(line, ctx); rec != nil {
		return rec
	}
	if isLikelyBareJSON(line) {
		record, err := parseBareJSONRecord(line)
		if err != nil {
			if ctx != nil {
				ctx.addNote("line %d: %v", ctx.lineIndex, err)
			}
			return nil
		}
		maybeConvertCloudTrail(&record, ctx)
		ctx.updateJSONStats(&record)
		return &record
	}
	return nil
}

func maybeConvertCloudTrail(record *Record, ctx *detectorContext) {
	if record == nil {
		return
	}
	if record.Type != LogTypeJSON && record.Type != LogTypeCloudTrail && !strings.Contains(record.Raw, "eventSource") {
		return
	}
	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(record.Raw), &payload); err != nil {
		return
	}
	if cloud := buildCloudTrailRecord(payload, record.Raw, ctx); cloud != nil {
		*record = *cloud
	}
}

func detectObjectStorage(line string, ctx *detectorContext) *Record {
	return parseObjectStorageLog(line)
}

func detectKeyValue(line string, ctx *detectorContext) *Record {
	return parseKeyValueLog(line)
}

func deriveSyslogSeverity(message string) string {
	lower := strings.ToLower(message)
	switch {
	case strings.Contains(lower, "error"), strings.Contains(lower, "failed"), strings.Contains(lower, "failure"), strings.Contains(lower, "denied"):
		return "ERROR"
	case strings.Contains(lower, "warn"), strings.Contains(lower, "full"), strings.Contains(lower, "dropped"):
		return "WARN"
	case strings.Contains(lower, "info"), strings.Contains(lower, "started"), strings.Contains(lower, "accepted"):
		return "INFO"
	default:
		return "INFO"
	}
}

func isLikelyJSON(line string) bool {
	line = strings.TrimSpace(line)
	return strings.HasPrefix(line, "{") && strings.HasSuffix(line, "}")
}

func isLikelyBareJSON(line string) bool {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "\"") || !strings.HasSuffix(line, "\"") {
		return false
	}
	return strings.Contains(line, "\":") && strings.Contains(line, ",")
}

func parseJSONWithFallback(line string, ctx *detectorContext) *Record {
	tryParse := func(payload string) (*Record, error) {
		record, err := parseJSONRecord(payload)
		if err != nil {
			return nil, err
		}
		maybeConvertCloudTrail(&record, ctx)
		ctx.updateJSONStats(&record)
		return &record, nil
	}

	if isLikelyJSON(line) {
		if rec, err := tryParse(line); err == nil {
			return rec
		} else if ctx != nil {
			ctx.addNote("line %d: %v", ctx.lineIndex, err)
		}
	}

	if strings.Contains(line, `\"`) {
		clean := strings.TrimSpace(line)
		clean = strings.Trim(clean, "\"")
		clean = strings.ReplaceAll(clean, `\"`, `"`)
		clean = strings.ReplaceAll(clean, `\\`, `\`)
		if isLikelyJSON(clean) {
			if rec, err := tryParse(clean); err == nil {
				rec.Raw = clean
				return rec
			} else if ctx != nil {
				ctx.addNote("line %d: %v", ctx.lineIndex, err)
			}
		}
	}

	return nil
}

func parseBareJSONRecord(line string) (Record, error) {
	wrapped := "{" + strings.TrimSpace(line) + "}"
	return parseJSONRecord(wrapped)
}

func tryParseMultilineJSON(lines []string, start int, ctx *detectorContext) (*Record, int) {
	if start < 0 || start >= len(lines) {
		return nil, 0
	}
	first := strings.TrimSpace(lines[start])
	if first == "" {
		return nil, 0
	}
	if !(strings.HasPrefix(first, "{") || strings.HasPrefix(first, "[")) {
		return nil, 0
	}
	if isLikelyJSON(first) {
		return nil, 0
	}
	var builder strings.Builder
	balance := 0
	consumed := 0
	for i := start; i < len(lines); i++ {
		line := lines[i]
		builder.WriteString(line)
		if !strings.HasSuffix(line, "\n") {
			builder.WriteByte('\n')
		}
		balance += strings.Count(line, "{")
		balance += strings.Count(line, "[")
		balance -= strings.Count(line, "}")
		balance -= strings.Count(line, "]")
		consumed++
		if balance <= 0 && strings.ContainsAny(line, "}]") {
			payload := builder.String()
			if record, err := parseJSONRecord(payload); err == nil {
				rec := record
				maybeConvertCloudTrail(&rec, ctx)
				rec.Raw = payload
				return &rec, consumed
			}
			break
		}
	}
	return nil, 0
}

func parseJSONRecord(line string) (Record, error) {
	var payload interface{}
	if err := json.Unmarshal([]byte(line), &payload); err != nil {
		return Record{}, err
	}
	attrs := make(map[string]string)
	flattenJSONObject("", payload, attrs)
	record := Record{
		Raw:        line,
		Type:       LogTypeJSON,
		Attributes: attrs,
	}
	if ts, ok := attrs["timestamp"]; ok {
		record.Timestamp = ts
	}
	if level, ok := attrs["level"]; ok {
		record.Severity = strings.ToUpper(level)
	}
	if msg, ok := attrs["message"]; ok {
		record.Body = msg
	}
	if httpRecord := buildHTTPRecordFromJSON(attrs, line); httpRecord != nil {
		return *httpRecord, nil
	}
	return record, nil
}

func flattenJSONObject(prefix string, value interface{}, dest map[string]string) {
	switch v := value.(type) {
	case map[string]interface{}:
		for key, child := range v {
			next := key
			if prefix != "" {
				next = prefix + "." + key
			}
			flattenJSONObject(next, child, dest)
		}
	case []interface{}:
		if prefix == "" {
			return
		}
		if b, err := json.Marshal(v); err == nil {
			dest[prefix] = string(b)
		}
	case string:
		if prefix != "" {
			dest[prefix] = v
		}
	case float64:
		if prefix != "" {
			if math.Trunc(v) == v {
				dest[prefix] = strconv.FormatInt(int64(v), 10)
			} else {
				dest[prefix] = strconv.FormatFloat(v, 'f', -1, 64)
			}
		}
	case bool:
		if prefix != "" {
			dest[prefix] = strconv.FormatBool(v)
		}
	default:
		if prefix != "" {
			if b, err := json.Marshal(v); err == nil {
				dest[prefix] = string(b)
			}
		}
	}
}

func buildHTTPRecordFromJSON(source map[string]string, raw string) *Record {
	if source == nil {
		return nil
	}
	method := strings.TrimSpace(source["method"])
	path := strings.TrimSpace(source["request"])
	status := strings.TrimSpace(source["status"])
	if method == "" || path == "" || status == "" {
		return nil
	}
	attributes := map[string]string{
		"http.request.method":       method,
		"url.path":                  path,
		"http.response.status_code": status,
	}
	if host := strings.TrimSpace(source["host"]); host != "" {
		attributes["host.name"] = host
	}
	if proto := strings.TrimSpace(source["protocol"]); proto != "" {
		attributes["network.protocol"] = proto
	}
	if bytesSent := strings.TrimSpace(source["bytes_sent"]); bytesSent != "" {
		attributes["http.response.body.bytes"] = bytesSent
	}
	if user := strings.TrimSpace(source["user-identifier"]); user != "" && user != "-" {
		attributes["user.name"] = user
	}
	timestamp := ""
	if timeLocal := strings.TrimSpace(source["time_local"]); timeLocal != "" {
		timestamp = normalizeApacheTimeLocal(timeLocal)
		if timestamp != "" {
			attributes["@timestamp"] = timestamp
		}
	}
	summary := fmt.Sprintf("%s %s -> %s", method, path, status)
	attributes["http.summary"] = summary
	attributes["message"] = summary
	record := &Record{
		Raw:        raw,
		Type:       LogTypeHTTPAccess,
		Timestamp:  timestamp,
		Body:       raw,
		Attributes: attributes,
	}
	return record
}

func safeValue(in string) string {
	in = strings.Trim(in, `"`)
	if in == "-" {
		return ""
	}
	return in
}

func sanitizeSize(in string) string {
	in = strings.TrimSpace(in)
	if in == "" || in == "-" {
		return ""
	}
	return in
}

func normalizeWindowsTimestamp(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	layouts := []string{
		"01/02/2006 03:04:05 PM",
		"1/2/2006 03:04:05 PM",
	}
	for _, layout := range layouts {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC().Format(time.RFC3339)
		}
	}
	return value
}

func normalizeCiscoTimestamp(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	layouts := []string{"Jan 2 15:04:05"}
	for _, layout := range layouts {
		if parsed, err := time.Parse(layout, value); err == nil {
			now := time.Now()
			parsed = parsed.AddDate(now.Year()-parsed.Year(), 0, 0)
			return parsed.UTC().Format(time.RFC3339)
		}
	}
	return value
}

func normalizeApacheErrorTimestamp(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	layouts := []string{
		"Mon Jan 02 15:04:05 2006",
	}
	for _, layout := range layouts {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC().Format(time.RFC3339)
		}
	}
	return value
}

func normalizeApacheTimeLocal(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	layouts := []string{
		"02/01/2006:15:04:05 -0700",
	}
	for _, layout := range layouts {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC().Format(time.RFC3339)
		}
	}
	return value
}

func normalizeBSDTimestamp(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if parsed, err := time.Parse("Jan 02 15:04:05", value); err == nil {
		now := time.Now()
		parsed = parsed.AddDate(now.Year()-parsed.Year(), 0, 0)
		return parsed.UTC().Format(time.RFC3339)
	}
	return value
}

func normalizeClickHouseTimestamp(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	layouts := []string{
		"2006.01.02 15:04:05.000000",
	}
	for _, layout := range layouts {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC().Format(time.RFC3339Nano)
		}
	}
	return value
}

func normalizeCEFTimestamp(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	layouts := []string{
		"01/02/2006 15:04",
		"01/02/2006 15:04:05",
		"1/2/2006 15:04",
		"1/2/2006 15:04:05",
	}
	for _, layout := range layouts {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC().Format(time.RFC3339)
		}
	}
	return value
}

func normalizeCSVFirewallTimestamp(value string) string {
	value = strings.TrimSpace(strings.Trim(value, `"`))
	if value == "" {
		return ""
	}
	layouts := []string{
		"Mon Jan 02 15:04:05 MST 2006",
		"Mon Jan _2 15:04:05 MST 2006",
	}
	for _, layout := range layouts {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC().Format(time.RFC3339)
		}
	}
	return value
}

func outcomeFromAction(action string) string {
	lower := strings.ToLower(strings.TrimSpace(action))
	switch lower {
	case "allow", "permitted", "accept":
		return "success"
	case "block", "deny", "denied", "reject":
		return "failure"
	default:
		return "unknown"
	}
}

func normalizeFluentBitTimestamp(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if num, err := strconv.ParseFloat(value, 64); err == nil {
		seconds := int64(num)
		nanos := int64((num - float64(seconds)) * 1e9)
		ts := time.Unix(seconds, nanos).UTC()
		return ts.Format(time.RFC3339Nano)
	}
	if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return parsed.UTC().Format(time.RFC3339Nano)
	}
	return value
}

func normalizeInfobloxTimestamp(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05Z07:00",
	}
	for _, layout := range layouts {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC().Format(time.RFC3339Nano)
		}
	}
	return value
}

func resolveInfobloxTimestamp(attrs map[string]string) string {
	if attrs == nil {
		return ""
	}
	if ts := normalizeInfobloxTimestamp(attrs["EventTime"]); ts != "" {
		return ts
	}
	if rawNano := strings.TrimSpace(attrs["Nanosec"]); rawNano != "" {
		if nanos, err := strconv.ParseInt(rawNano, 10, 64); err == nil {
			return time.Unix(0, nanos).UTC().Format(time.RFC3339Nano)
		}
	}
	if rawTs := strings.TrimSpace(attrs["Timestamp"]); rawTs != "" {
		if seconds, err := strconv.ParseInt(rawTs, 10, 64); err == nil {
			return time.Unix(seconds, 0).UTC().Format(time.RFC3339Nano)
		}
		if floatVal, err := strconv.ParseFloat(rawTs, 64); err == nil {
			secs := int64(floatVal)
			nanos := int64((floatVal - float64(secs)) * 1e9)
			return time.Unix(secs, nanos).UTC().Format(time.RFC3339Nano)
		}
		return normalizeInfobloxTimestamp(rawTs)
	}
	return ""
}

func deriveFluentBitSeverity(message string) string {
	if message == "" {
		return "INFO"
	}
	lower := strings.ToLower(message)
	switch {
	case strings.Contains(lower, "error"), strings.Contains(lower, "failed"), strings.Contains(lower, "failure"):
		return "ERROR"
	case strings.Contains(lower, "warn"):
		return "WARN"
	default:
		return "INFO"
	}
}

func normalizeCEFSeverity(raw string) string {
	severity := strings.TrimSpace(raw)
	if severity == "" {
		return "INFO"
	}
	if num, err := strconv.Atoi(severity); err == nil {
		switch {
		case num >= 8:
			return "ERROR"
		case num >= 5:
			return "WARN"
		case num >= 1:
			return "INFO"
		default:
			return "DEBUG"
		}
	}
	upper := strings.ToUpper(severity)
	switch upper {
	case "INFO", "INFORMATION", "INFORMATIONAL":
		return "INFO"
	case "WARN", "WARNING":
		return "WARN"
	case "ERR", "ERROR", "CRITICAL", "FATAL":
		return "ERROR"
	case "DEBUG", "TRACE":
		return "DEBUG"
	default:
		return "INFO"
	}
}

func parseCEFExtensions(input string) map[string]string {
	result := map[string]string{}
	input = strings.TrimSpace(input)
	if input == "" {
		return result
	}
	length := len(input)
	i := 0
	for i < length {
		for i < length && input[i] == ' ' {
			i++
		}
		if i >= length {
			break
		}
		keyStart := i
		for i < length && input[i] != '=' {
			i++
		}
		if i >= length {
			break
		}
		key := strings.TrimSpace(input[keyStart:i])
		i++ // skip '='
		var valueBuilder strings.Builder
		for i < length {
			if input[i] == '\\' && i+1 < length {
				valueBuilder.WriteByte(input[i+1])
				i += 2
				continue
			}
			if input[i] == ' ' {
				j := i + 1
				for j < length && input[j] == ' ' {
					j++
				}
				if j >= length {
					i = j
					break
				}
				k := j
				for k < length && input[k] != ' ' && input[k] != '=' {
					k++
				}
				if k < length && input[k] == '=' {
					i = j
					break
				}
			}
			valueBuilder.WriteByte(input[i])
			i++
		}
		value := strings.TrimSpace(valueBuilder.String())
		if key != "" {
			result[key] = value
		}
	}
	return result
}

func looksLikeWindowsStart(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	prefixes := []string{"Date:", "Source:", "Log Name:", "LogName:", "Event ID:", "EventID:"}
	for _, prefix := range prefixes {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func mapWindowsSeverity(level string) string {
	lvl := strings.ToUpper(strings.TrimSpace(level))
	switch lvl {
	case "INFORMATION", "INFO", "INFORMATIONAL":
		return "INFO"
	case "WARNING", "WARN":
		return "WARN"
	case "ERROR", "CRITICAL", "FATAL":
		return "ERROR"
	case "SUCCESS", "SUCCESSAUDIT":
		return "INFO"
	case "FAILURE", "FAILUREAUDIT":
		return "ERROR"
	}
	if lvl == "" {
		return "INFO"
	}
	return lvl
}

func mapWindowsXMLSeverity(level string) string {
	level = strings.TrimSpace(level)
	switch level {
	case "0", "4":
		return "INFO"
	case "1", "2":
		return "ERROR"
	case "3":
		return "WARN"
	case "5":
		return "DEBUG"
	default:
		return mapWindowsSeverity(level)
	}
}

func parseWindowsEvent(lines []string) (*Record, int) {
	raw := map[string]string{}
	var rawLines []string
	consumed := 0
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			consumed++
			break
		}
		rawLines = append(rawLines, line)
		consumed++

		if parts := strings.SplitN(line, ":", 2); len(parts) == 2 {
			key := strings.TrimSpace(parts[0])
			val := strings.TrimSpace(parts[1])
			raw[key] = val
		}
		if strings.HasPrefix(line, "Date:") && raw["timestamp"] == "" {
			if parsed, err := time.Parse("01/02/2006 3:04:05 PM", strings.TrimSpace(strings.TrimPrefix(line, "Date:"))); err == nil {
				raw["timestamp"] = parsed.UTC().Format(time.RFC3339)
			}
		}
	}
	if len(rawLines) == 0 {
		return nil, consumed
	}

	timestamp := strings.TrimSpace(raw["timestamp"])
	levelRaw := strings.ToUpper(strings.TrimSpace(raw["Level"]))
	severity := mapWindowsSeverity(levelRaw)
	keywords := strings.TrimSpace(raw["Keywords"])
	outcome := "unknown"
	lowerKeywords := strings.ToLower(keywords)
	switch {
	case strings.Contains(lowerKeywords, "success"):
		outcome = "success"
	case strings.Contains(lowerKeywords, "fail"):
		outcome = "failure"
	}

	attrs := map[string]string{
		"event.dataset": "windows_xml_event",
	}
	if timestamp != "" {
		attrs["@timestamp"] = timestamp
	}
	if provider := strings.TrimSpace(raw["Source"]); provider != "" {
		attrs["event.provider"] = provider
	}
	if code := strings.TrimSpace(raw["Event ID"]); code != "" {
		attrs["event.code"] = code
	}
	if action := strings.TrimSpace(raw["Task Category"]); action != "" {
		attrs["event.action"] = action
	}
	if keywords != "" {
		attrs["event.reason"] = keywords
	}
	if host := strings.TrimSpace(raw["Computer"]); host != "" {
		attrs["host.name"] = host
	}
	if desc := strings.TrimSpace(raw["Description"]); desc != "" {
		attrs["message"] = desc
	}
	if sid := strings.TrimSpace(raw["Security ID"]); sid != "" {
		attrs["user.id"] = sid
	}
	if account := strings.TrimSpace(raw["Account Name"]); account != "" {
		attrs["user.name"] = account
	}
	if severity != "" {
		attrs["log.level"] = severity
	}
	if outcome != "" {
		attrs["event.outcome"] = outcome
	}

	sections := buildWindowsDetailSections(rawLines)
	applyWindowsOCSFMappings(attrs, sections, outcome)

	body := attrs["message"]
	if body == "" {
		body = attrs["event.action"]
	}
	header := copyStringMap(raw)
	if timestamp != "" {
		if header == nil {
			header = map[string]string{}
		}
		header["NormalizedTimestamp"] = timestamp
	}
	if jsonBody := marshalWindowsEventJSON(header, sections); jsonBody != "" {
		attrs["windows.event_json"] = jsonBody
		body = jsonBody
	}
	fillWindowsKVSummary(attrs, raw, sections)

	record := &Record{
		Raw:        strings.Join(rawLines, "\n"),
		Type:       LogTypeWindows,
		Timestamp:  timestamp,
		Severity:   severity,
		Body:       body,
		Attributes: attrs,
	}
	return record, consumed
}

func looksLikeWindowsExportStart(line string) bool {
	line = strings.TrimSpace(line)
	return windowsExportStartRegex.MatchString(line)
}

func looksLikeWindowsXMLStart(line string) bool {
	line = strings.TrimSpace(line)
	return strings.HasPrefix(line, "<Event")
}

func parseWindowsExportEvent(lines []string) (*Record, int) {
	if len(lines) == 0 {
		return nil, 0
	}
	first := strings.TrimSpace(lines[0])
	if !looksLikeWindowsExportStart(first) {
		return nil, 0
	}
	consumed := 1
	fields := make(map[string]string)
	for consumed < len(lines) {
		line := strings.TrimRight(lines[consumed], "\r\n")
		if strings.TrimSpace(line) == "" {
			consumed++
			break
		}
		if eq := strings.Index(line, "="); eq != -1 {
			key := strings.TrimSpace(line[:eq])
			val := strings.TrimSpace(line[eq+1:])
			fields[key] = val
		}
		consumed++
	}

	var extraMessage []string
	for consumed < len(lines) {
		line := lines[consumed]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			consumed++
			continue
		}
		if looksLikeWindowsExportStart(line) || looksLikeWindowsStart(line) {
			break
		}
		extraMessage = append(extraMessage, line)
		consumed++
	}

	timestamp := first
	if parsed, err := time.Parse("01/02/2006 03:04:05 PM", first); err == nil {
		timestamp = parsed.UTC().Format(time.RFC3339)
	}
	severity := mapWindowsSeverity(fields["Type"])
	keywords := strings.TrimSpace(fields["Keywords"])
	outcome := "unknown"
	lowerKeywords := strings.ToLower(keywords)
	switch {
	case strings.Contains(lowerKeywords, "success"):
		outcome = "success"
	case strings.Contains(lowerKeywords, "fail"):
		outcome = "failure"
	}

	message := strings.TrimSpace(fields["Message"])
	if len(extraMessage) > 0 {
		if message != "" {
			message += "\n" + strings.Join(extraMessage, "\n")
		} else {
			message = strings.Join(extraMessage, "\n")
		}
	}

	attrs := map[string]string{
		"event.dataset": "windows_security",
	}
	if timestamp != "" {
		attrs["@timestamp"] = timestamp
	}
	if provider := strings.TrimSpace(fields["SourceName"]); provider != "" {
		attrs["event.provider"] = provider
	}
	if code := strings.TrimSpace(fields["EventCode"]); code != "" {
		attrs["event.code"] = code
	}
	if eventType := strings.TrimSpace(fields["EventType"]); eventType != "" {
		attrs["event.type"] = eventType
	}
	if action := strings.TrimSpace(fields["TaskCategory"]); action != "" {
		attrs["event.action"] = action
	}
	if keywords != "" {
		attrs["event.reason"] = keywords
	}
	if host := strings.TrimSpace(fields["ComputerName"]); host != "" {
		attrs["host.name"] = host
	}
	if recordID := strings.TrimSpace(fields["RecordNumber"]); recordID != "" {
		attrs["winlog.record_id"] = recordID
	}
	if opcode := strings.TrimSpace(fields["OpCode"]); opcode != "" {
		attrs["event.code_description"] = opcode
	}
	if message != "" {
		attrs["message"] = message
	}
	if severity != "" {
		attrs["log.level"] = severity
	}
	if outcome != "" {
		attrs["event.outcome"] = outcome
	}

	sections := buildWindowsSectionsFromMessage(message)
	header := copyStringMap(fields)
	if timestamp != "" {
		if header == nil {
			header = map[string]string{}
		}
		header["NormalizedTimestamp"] = timestamp
	}
	body := message
	if jsonBody := marshalWindowsEventJSON(header, sections); jsonBody != "" {
		attrs["windows.event_json"] = jsonBody
		body = jsonBody
	}
	fillWindowsKVSummary(attrs, fields, sections)

	return &Record{
		Raw:        strings.Join(lines[:consumed], "\n"),
		Type:       LogTypeWindows,
		Timestamp:  timestamp,
		Severity:   severity,
		Body:       body,
		Attributes: attrs,
	}, consumed
}

func parseWindowsXMLEvent(lines []string) (*Record, int) {
	if len(lines) == 0 {
		return nil, 0
	}
	first := strings.TrimSpace(lines[0])
	if !looksLikeWindowsXMLStart(first) {
		return nil, 0
	}
	var builder strings.Builder
	consumed := 0
	depth := 0
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "<Event ") || strings.HasPrefix(trimmed, "<Event>") {
			depth++
		}
		builder.WriteString(line)
		builder.WriteByte('\n')
		consumed++
		if strings.Contains(trimmed, "</Event>") {
			depth--
			if depth <= 0 {
				break
			}
		}
	}
	if consumed == 0 {
		return nil, 0
	}
	if depth > 0 {
		return nil, consumed
	}
	rawXML := builder.String()
	clean := windowsXMLNamespaceRegex.ReplaceAllString(rawXML, "")
	var evt windowsEventXML
	decoder := xml.NewDecoder(strings.NewReader(clean))
	if err := decoder.Decode(&evt); err != nil || evt.System.EventID == "" {
		return nil, consumed
	}

	header := map[string]string{
		"Source":        strings.TrimSpace(evt.System.Provider.Name),
		"Event ID":      strings.TrimSpace(evt.System.EventID),
		"Level":         strings.TrimSpace(evt.System.Level),
		"Task Category": strings.TrimSpace(evt.System.Task),
		"Keywords":      strings.TrimSpace(evt.System.Keywords),
		"Computer":      strings.TrimSpace(evt.System.Computer),
		"Record Number": strings.TrimSpace(evt.System.EventRecordID),
		"Date":          strings.TrimSpace(evt.System.TimeCreated.SystemTime),
		"Channel":       strings.TrimSpace(evt.System.Channel),
		"Version":       strings.TrimSpace(evt.System.Version),
	}

	dataMap := make(map[string]string, len(evt.EventData.Data))
	for _, entry := range evt.EventData.Data {
		name := strings.TrimSpace(entry.Name)
		value := strings.TrimSpace(entry.Value)
		if name == "" || value == "" {
			continue
		}
		dataMap[name] = value
	}

	sections := make(map[string]map[string]string)
	for name, value := range dataMap {
		if mapping, ok := windowsXMLSectionMap[name]; ok {
			if _, exists := sections[mapping.section]; !exists {
				sections[mapping.section] = make(map[string]string)
			}
			sections[mapping.section][mapping.key] = value
		}
	}

	timestamp := strings.TrimSpace(evt.System.TimeCreated.SystemTime)
	severity := mapWindowsXMLSeverity(evt.System.Level)
	keywords := strings.TrimSpace(evt.System.Keywords)

	attrs := map[string]string{
		"event.dataset": "windows_security",
	}
	if provider := strings.TrimSpace(evt.System.Provider.Name); provider != "" {
		attrs["event.provider"] = provider
	}
	if evtID := strings.TrimSpace(evt.System.EventID); evtID != "" {
		attrs["event.code"] = evtID
	}
	if task := strings.TrimSpace(evt.System.Task); task != "" {
		attrs["event.type"] = task
		attrs["event.action"] = task
	}
	if keywords != "" {
		attrs["event.reason"] = keywords
	}
	if host := strings.TrimSpace(evt.System.Computer); host != "" {
		attrs["host.name"] = host
	}
	if channel := strings.TrimSpace(evt.System.Channel); channel != "" {
		attrs["log.file.name"] = channel
	}
	if recordID := strings.TrimSpace(evt.System.EventRecordID); recordID != "" {
		attrs["winlog.record_id"] = recordID
	}
	if pid := strings.TrimSpace(evt.System.Execution.ProcessID); pid != "" {
		attrs["process.pid"] = pid
	}
	if tid := strings.TrimSpace(evt.System.Execution.ThreadID); tid != "" {
		attrs["process.thread.id"] = tid
	}
	if severity != "" {
		attrs["log.level"] = severity
	}
	if timestamp != "" {
		attrs["@timestamp"] = timestamp
		header["NormalizedTimestamp"] = timestamp
	}
	if keywords != "" && strings.Contains(strings.ToLower(keywords), "success") {
		attrs["event.outcome"] = "success"
	}

	if ip := strings.TrimSpace(dataMap["IpAddress"]); ip != "" {
		attrs["client.address"] = ip
	}
	if port := strings.TrimSpace(dataMap["IpPort"]); port != "" {
		attrs["client.port"] = port
	}
	if tgtUser := strings.TrimSpace(dataMap["TargetUserName"]); tgtUser != "" {
		attrs["user.name"] = tgtUser
	}
	if tgtDomain := strings.TrimSpace(dataMap["TargetDomainName"]); tgtDomain != "" {
		attrs["user.domain"] = tgtDomain
	}

	if xmlBody := marshalWindowsEventJSON(header, sections); xmlBody != "" {
		attrs["windows.event_json"] = xmlBody
	}
	fillWindowsKVSummary(attrs, header, sections)
	attrs["windows.event_xml"] = rawXML
	attrs["windows.event_format"] = "xml"

	if len(sections) > 0 {
		applyWindowsOCSFMappings(attrs, sections, attrs["event.outcome"])
	}

	body := attrs["message"]
	if body == "" {
		if attrs["windows.event_json"] != "" {
			body = attrs["windows.event_json"]
		} else if provider := attrs["event.provider"]; provider != "" && attrs["event.code"] != "" {
			body = fmt.Sprintf("Windows Event %s from %s", attrs["event.code"], provider)
		} else {
			body = strings.TrimSpace(rawXML)
		}
	}

	return &Record{
		Raw:        rawXML,
		Type:       LogTypeWindowsXML,
		Timestamp:  timestamp,
		Severity:   severity,
		Body:       body,
		Attributes: attrs,
	}, consumed
}

func buildWindowsDetailSections(lines []string) map[string]map[string]string {
	sections := make(map[string]map[string]string)
	current := ""
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			current = ""
			continue
		}
		if !strings.Contains(trimmed, ":") {
			continue
		}
		parts := strings.SplitN(trimmed, ":", 2)
		key := strings.TrimSpace(parts[0])
		val := ""
		if len(parts) == 2 {
			val = strings.TrimSpace(parts[1])
		}
		if val == "" {
			current = key
			continue
		}
		target := current
		if target == "" {
			if fallback, ok := windowsDetailSectionFallback[key]; ok {
				target = fallback
				current = target
			}
		}
		if target == "" {
			continue
		}
		if _, ok := sections[target]; !ok {
			sections[target] = make(map[string]string)
		}
		sections[target][key] = val
	}
	return sections
}

func buildWindowsSectionsFromMessage(message string) map[string]map[string]string {
	message = strings.TrimSpace(message)
	if message == "" {
		return nil
	}
	normalized := message
	for _, header := range windowsSectionHeaders {
		token := header + ":"
		normalized = strings.ReplaceAll(normalized, token, "\n"+token+"\n")
	}
	for _, key := range windowsDetailKeys {
		token := key + ":"
		normalized = strings.ReplaceAll(normalized, token, "\n"+token)
	}
	lines := strings.Split(normalized, "\n")
	return buildWindowsDetailSections(lines)
}

func applyWindowsOCSFMappings(attrs map[string]string, sections map[string]map[string]string, outcome string) {
	if attrs == nil {
		return
	}
	attrs["ocsf.event.class_name"] = "Authentication"
	attrs["ocsf.event.category"] = "Identity & Access Management"
	attrs["ocsf.event.type"] = "Logon"
	if outcome != "" {
		attrs["ocsf.event.status"] = strings.Title(outcome)
	}

	if subject := sections["Subject"]; subject != nil {
		setIfNotEmpty(attrs, "ocsf.actor.user.id", subject["Security ID"])
		setIfNotEmpty(attrs, "ocsf.actor.user.name", subject["Account Name"])
		setIfNotEmpty(attrs, "ocsf.actor.user.domain", subject["Account Domain"])
		setIfNotEmpty(attrs, "ocsf.authentication.session_id", subject["Logon ID"])
	}

	if newLogon := sections["New Logon"]; newLogon != nil {
		setIfNotEmpty(attrs, "ocsf.target.user.id", newLogon["Security ID"])
		setIfNotEmpty(attrs, "ocsf.target.user.name", newLogon["Account Name"])
		setIfNotEmpty(attrs, "ocsf.target.user.domain", newLogon["Account Domain"])
		setIfNotEmpty(attrs, "ocsf.authentication.logon_id", newLogon["Logon ID"])
		setIfNotEmpty(attrs, "ocsf.authentication.linked_logon_id", newLogon["Linked Logon ID"])
		setIfNotEmpty(attrs, "ocsf.authentication.logon_guid", newLogon["Logon GUID"])
	}

	if logonInfo := sections["Logon Information"]; logonInfo != nil {
		setIfNotEmpty(attrs, "ocsf.authentication.logon_type", logonInfo["Logon Type"])
		setIfNotEmpty(attrs, "ocsf.authentication.restricted_admin_mode", logonInfo["Restricted Admin Mode"])
		setIfNotEmpty(attrs, "ocsf.authentication.virtual_account", logonInfo["Virtual Account"])
		setIfNotEmpty(attrs, "ocsf.authentication.elevated_token", logonInfo["Elevated Token"])
	}

	if processInfo := sections["Process Information"]; processInfo != nil {
		setIfNotEmpty(attrs, "ocsf.process.id", processInfo["Process ID"])
		setIfNotEmpty(attrs, "ocsf.process.name", processInfo["Process Name"])
	}

	if networkInfo := sections["Network Information"]; networkInfo != nil {
		setIfNotEmpty(attrs, "ocsf.network.workstation", networkInfo["Workstation Name"])
		setIfNotEmpty(attrs, "ocsf.src.ip", networkInfo["Source Network Address"])
		setIfNotEmpty(attrs, "ocsf.src.port", networkInfo["Source Port"])
	}

	if authInfo := sections["Detailed Authentication Information"]; authInfo != nil {
		setIfNotEmpty(attrs, "ocsf.authentication.logon_process", authInfo["Logon Process"])
		setIfNotEmpty(attrs, "ocsf.authentication.package", authInfo["Authentication Package"])
		setIfNotEmpty(attrs, "ocsf.authentication.key_length", authInfo["Key Length"])
	}
}

func setIfNotEmpty(attrs map[string]string, key, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	if _, exists := attrs[key]; exists {
		return
	}
	attrs[key] = value
}

func enrichOCSFAttributes(rec *Record) {
	if rec == nil || len(rec.Attributes) == 0 {
		return
	}
	attrs := rec.Attributes
	desc := defaultOCSFDescriptor(rec.Type)

	setIfNotEmpty(attrs, "ocsf.event.class_name", firstNonEmpty(attrs["event.category"], desc.className))
	setIfNotEmpty(attrs, "ocsf.event.category", firstNonEmpty(desc.category, attrs["event.category"]))
	eventType := firstNonEmpty(desc.eventType, string(rec.Type))
	setIfNotEmpty(attrs, "ocsf.event.type", eventType)
	if outcome := firstNonEmpty(attrs["event.outcome"]); outcome != "" {
		setIfNotEmpty(attrs, "ocsf.event.status", strings.Title(outcome))
	}
	if lvl := firstNonEmpty(attrs["log.level"]); lvl != "" {
		setIfNotEmpty(attrs, "ocsf.severity", strings.ToUpper(lvl))
	}

	setIfNotEmpty(attrs, "ocsf.actor.user.id", attrs["user.id"])
	setIfNotEmpty(attrs, "ocsf.actor.user.name", firstNonEmpty(attrs["source.user"], attrs["user.name"], attrs["cef.extension.suser"]))
	setIfNotEmpty(attrs, "ocsf.actor.user.domain", firstNonEmpty(attrs["user.domain"], attrs["source.domain"]))

	setIfNotEmpty(attrs, "ocsf.target.user.id", attrs["destination.user.id"])
	setIfNotEmpty(attrs, "ocsf.target.user.name", firstNonEmpty(attrs["destination.user"], attrs["cef.extension.duser"]))
	setIfNotEmpty(attrs, "ocsf.target.user.domain", firstNonEmpty(attrs["destination.user.domain"], attrs["destination.domain"]))

	setIfNotEmpty(attrs, "ocsf.src.ip", firstNonEmpty(attrs["source.ip"], attrs["client.address"], attrs["observer.ip"], attrs["host.ip"], attrs["observer.name"]))
	setIfNotEmpty(attrs, "ocsf.src.port", firstNonEmpty(attrs["source.port"], attrs["client.port"]))
	setIfNotEmpty(attrs, "ocsf.network.workstation", firstNonEmpty(attrs["host.name"], attrs["observer.name"]))
	setIfNotEmpty(attrs, "ocsf.process.id", attrs["process.pid"])
	setIfNotEmpty(attrs, "ocsf.process.name", firstNonEmpty(attrs["process.name"], attrs["service.name"]))
}

func defaultOCSFDescriptor(t LogType) ocsfDescriptor {
	if desc, ok := ocsfTypeDefaults[t]; ok {
		if desc.className == "" {
			desc.className = "Log Activity"
		}
		if desc.category == "" {
			desc.category = "Application"
		}
		if desc.eventType == "" {
			desc.eventType = string(t)
		}
		return desc
	}
	return ocsfDescriptor{
		className: "Log Activity",
		category:  "Application",
		eventType: string(t),
	}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" || trimmed == "-" {
			continue
		}
		return trimmed
	}
	return ""
}

func parseContentManagement(line string) *Record {
	if contentManagementRegex == nil {
		return nil
	}
	if !contentManagementRegex.MatchString(line) {
		return nil
	}
	attrs := map[string]string{
		"message":              strings.TrimSpace(line),
		"event.category":       "content_management",
		"event.type":           "policy",
		"content.action":       "filtered",
		"content.block_reason": "blocklisted_object",
	}
	if match := contentUUIDRegex.FindStringSubmatch(line); len(match) > 1 {
		attrs["content.uuid"] = match[1]
	}
	if match := contentAuxRegex.FindStringSubmatch(line); len(match) > 1 {
		attrs["content.aux_id"] = match[1]
	}
	return &Record{
		Raw:        line,
		Type:       LogTypeCMS,
		Severity:   "INFO",
		Body:       line,
		Attributes: attrs,
	}
}

func parseBigtableConfigLog(line string) *Record {
	if bigtableConfigRegex == nil {
		return nil
	}
	match := bigtableConfigRegex.FindStringSubmatch(strings.TrimSpace(line))
	if match == nil {
		return nil
	}
	groups := matchToMap(bigtableConfigRegex, match)
	fieldsPayload := strings.TrimSpace(groups["fields"])
	attrs := map[string]string{
		"message": strings.TrimSpace(line),
	}
	if fieldsPayload != "" {
		attrs["config.raw"] = fieldsPayload
		for key, value := range parseBigtableConfigFields(fieldsPayload) {
			if key == "" {
				continue
			}
			attrs["config."+key] = value
		}
	}
	return &Record{
		Raw:        line,
		Type:       LogTypeBigtable,
		Severity:   "INFO",
		Body:       strings.TrimSpace(line),
		Attributes: attrs,
	}
}

func parseWindowsSingleLine(line string) *Record {
	if windowsSingleLineRegex == nil {
		return nil
	}
	match := windowsSingleLineRegex.FindStringSubmatch(strings.TrimSpace(line))
	if match == nil {
		return nil
	}
	groups := matchToMap(windowsSingleLineRegex, match)
	timestamp := normalizeWindowsTimestamp(groups["timestamp"])
	severity := mapWindowsSeverity(groups["type"])
	message := strings.TrimSpace(groups["message"])
	keywords := strings.TrimSpace(groups["keywords"])
	eventOutcome := "unknown"
	lowerKeywords := strings.ToLower(keywords)
	switch {
	case strings.Contains(lowerKeywords, "success"):
		eventOutcome = "success"
	case strings.Contains(lowerKeywords, "fail"):
		eventOutcome = "failure"
	}
	attrs := map[string]string{
		"event.dataset":  "windows_security",
		"event.code":     strings.TrimSpace(groups["eventCode"]),
		"event.type":     strings.TrimSpace(groups["eventType"]),
		"event.category": "authentication",
		"event.outcome":  eventOutcome,
		"host.name":      strings.TrimSpace(groups["computerName"]),
		"event.provider": strings.TrimSpace(groups["sourceName"]),
		"log.file.name":  strings.TrimSpace(groups["logName"]),
		"log.record_id":  strings.TrimSpace(groups["recordNumber"]),
		"event.action":   strings.TrimSpace(groups["taskCategory"]),
		"event.reason":   keywords,
		"message":        message,
		"log.level":      severity,
	}
	if timestamp != "" {
		attrs["@timestamp"] = timestamp
	}
	sections := buildWindowsSectionsFromMessage(message)
	applyWindowsOCSFMappings(attrs, sections, eventOutcome)
	header := copyStringMap(groups)
	if timestamp != "" {
		if header == nil {
			header = map[string]string{}
		}
		header["NormalizedTimestamp"] = timestamp
	}
	body := message
	if body == "" {
		body = line
	}
	if jsonBody := marshalWindowsEventJSON(header, sections); jsonBody != "" {
		attrs["windows.event_json"] = jsonBody
		body = jsonBody
	}
	fillWindowsKVSummary(attrs, groups, sections)
	return &Record{
		Raw:        line,
		Type:       LogTypeWindows,
		Timestamp:  timestamp,
		Severity:   severity,
		Body:       body,
		Attributes: attrs,
	}
}

func parseWindowsJSONLine(line string) *Record {
	line = strings.TrimSpace(line)
	if line == "" || !isLikelyJSON(line) {
		return nil
	}
	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(line), &payload); err != nil {
		return nil
	}
	if _, ok := payload["EventID"]; !ok {
		return nil
	}
	attrs := make(map[string]string)
	flattenJSONObject("", payload, attrs)
	attrs["event.dataset"] = "windows_json_event"
	attrs["windows.event_json"] = line

	timestamp := strings.TrimSpace(attrs["TimeCreated"])
	if timestamp != "" {
		attrs["@timestamp"] = timestamp
	}
	if provider := strings.TrimSpace(attrs["ProviderName"]); provider != "" {
		attrs["event.provider"] = provider
	}
	if code := strings.TrimSpace(attrs["EventID"]); code != "" {
		attrs["event.code"] = code
	}
	if host := strings.TrimSpace(attrs["Computer"]); host != "" {
		attrs["host.name"] = host
	}
	if channel := strings.TrimSpace(attrs["Channel"]); channel != "" {
		attrs["log.file.name"] = channel
	}
	if task := strings.TrimSpace(attrs["Task"]); task != "" {
		attrs["event.action"] = task
		attrs["event.type"] = task
	}
	keywords := strings.TrimSpace(attrs["Keywords"])
	if keywords != "" {
		attrs["event.reason"] = keywords
	}
	levelRaw := strings.TrimSpace(attrs["Level"])
	severity := mapWindowsSeverity(levelRaw)
	if severity != "" {
		attrs["log.level"] = severity
	}
	if opcode := strings.TrimSpace(attrs["Opcode"]); opcode != "" {
		attrs["event.category"] = opcode
	}

	message := strings.TrimSpace(attrs["EventData.Message"])
	if message == "" {
		message = strings.TrimSpace(attrs["Message"])
	}
	if message != "" {
		attrs["message"] = message
	}

	for _, spec := range windowsXMLEventDataFieldSpecs {
		key := fmt.Sprintf("EventData.%s", spec.Name)
		if attrs[spec.Field] != "" {
			continue
		}
		if val := strings.TrimSpace(attrs[key]); val != "" {
			attrs[spec.Field] = val
		}
	}

	outcome := "unknown"
	lowerKeywords := strings.ToLower(keywords)
	switch {
	case strings.Contains(lowerKeywords, "success"):
		outcome = "success"
	case strings.Contains(lowerKeywords, "fail"):
		outcome = "failure"
	}
	if outcome != "" {
		attrs["event.outcome"] = outcome
	}

	body := message
	if body == "" {
		body = line
	}

	return &Record{
		Raw:        line,
		Type:       LogTypeWindowsJSON,
		Timestamp:  timestamp,
		Severity:   severity,
		Body:       body,
		Attributes: attrs,
	}
}

func parseCoreDNSLog(line string) *Record {
	return parseCoreDNSWithRegex(line, corednsRegex)
}

func parseCoreDNSWithRegex(line string, re *regexp.Regexp) *Record {
	if re == nil {
		return nil
	}
	match := re.FindStringSubmatch(strings.TrimSpace(line))
	if match == nil {
		return nil
	}
	groups := matchToMap(re, match)
	level := strings.ToUpper(strings.TrimSpace(groups["level"]))
	severity := "INFO"
	switch level {
	case "ERROR", "ERR", "FATAL":
		severity = "ERROR"
	case "WARNING", "WARN":
		severity = "WARN"
	case "DEBUG":
		severity = "DEBUG"
	}
	client := strings.TrimSpace(groups["client"])
	clientIP := client
	clientPort := ""
	if host, port, ok := strings.Cut(client, ":"); ok {
		clientIP = host
		clientPort = port
	}
	query := strings.TrimSpace(groups["query"])
	queryParts := strings.Fields(query)
	var rrType, rrClass, rrName string
	if len(queryParts) >= 3 {
		rrType = strings.TrimSuffix(strings.ToUpper(queryParts[0]), ",")
		rrClass = strings.ToUpper(queryParts[1])
		rrName = strings.TrimSuffix(queryParts[2], ".")
	}
	rcode := strings.ToUpper(strings.TrimSpace(groups["rcode"]))
	attrs := map[string]string{
		"client.address":     clientIP,
		"dns.id":             strings.TrimSpace(groups["queryId"]),
		"dns.question.name":  rrName,
		"dns.question.type":  rrType,
		"dns.question.class": rrClass,
		"dns.response_code":  rcode,
		"dns.header_flags":   strings.TrimSpace(groups["flags"]),
		"message":            query,
		"log.level":          severity,
	}
	if clientPort != "" {
		attrs["client.port"] = clientPort
	}
	if size := strings.TrimSpace(groups["size"]); size != "" {
		attrs["network.bytes"] = size
	}
	if duration := strings.TrimSpace(groups["duration"]); duration != "" {
		if nanos := secondsToNanoseconds(duration); nanos != "" {
			attrs["event.duration"] = nanos
		} else {
			attrs["event.duration"] = duration
		}
	}

	outcome := "unknown"
	switch {
	case severity == "ERROR":
		outcome = "failure"
	case rcode == "NOERROR":
		outcome = "success"
	case rcode != "":
		outcome = "failure"
	}
	attrs["event.outcome"] = outcome
	return &Record{
		Raw:        line,
		Type:       LogTypeDNSResolver,
		Severity:   severity,
		Body:       query,
		Attributes: attrs,
	}
}

func parseClickHouseLog(line string) *Record {
	if clickHouseRegex == nil {
		return nil
	}
	match := clickHouseRegex.FindStringSubmatch(strings.TrimSpace(line))
	if match == nil {
		return nil
	}
	groups := matchToMap(clickHouseRegex, match)
	timestamp := normalizeClickHouseTimestamp(groups["timestamp"])
	level := strings.ToUpper(strings.TrimSpace(groups["level"]))
	severity := "INFO"
	switch level {
	case "TRACE", "DEBUG":
		severity = "DEBUG"
	case "NOTICE", "INFORMATION" /*rare*/, "INFO":
		severity = "INFO"
	case "WARNING", "WARN":
		severity = "WARN"
	case "ERROR", "CRITICAL", "FATAL":
		severity = "ERROR"
	}
	attrs := map[string]string{
		"log.level":            level,
		"thread.id":            strings.TrimSpace(groups["thread"]),
		"log.context":          strings.TrimSpace(groups["context"]),
		"clickhouse.component": strings.TrimSpace(groups["component"]),
		"clickhouse.module":    strings.TrimSpace(groups["module"]),
		"message":              strings.TrimSpace(groups["message"]),
	}
	return &Record{
		Raw:        line,
		Type:       LogTypeClickHouse,
		Timestamp:  timestamp,
		Severity:   severity,
		Body:       strings.TrimSpace(groups["message"]),
		Attributes: attrs,
	}
}

func parseCEFLog(line string) *Record {
	if cefSyslogRegex == nil {
		return nil
	}
	rawLine := strings.TrimSpace(line)
	match := cefSyslogRegex.FindStringSubmatch(rawLine)
	if match == nil {
		return nil
	}
	groups := matchToMap(cefSyslogRegex, match)
	rawTimestamp := strings.TrimSpace(groups["timestamp"])
	timestamp := normalizeCEFTimestamp(rawTimestamp)
	cefPayload := strings.TrimSpace(groups["cef"])
	if !strings.HasPrefix(cefPayload, "CEF:") {
		return nil
	}
	cefPayload = strings.TrimPrefix(cefPayload, "CEF:")
	parts := strings.SplitN(cefPayload, "|", 8)
	if len(parts) < 7 {
		return nil
	}
	version := strings.TrimSpace(parts[0])
	vendor := strings.TrimSpace(parts[1])
	product := strings.TrimSpace(parts[2])
	deviceVersion := strings.TrimSpace(parts[3])
	signatureID := strings.TrimSpace(parts[4])
	name := strings.TrimSpace(parts[5])
	severityRaw := ""
	extensionsRaw := ""
	if len(parts) >= 7 {
		severityRaw = strings.TrimSpace(parts[6])
	}
	if len(parts) == 8 {
		extensionsRaw = parts[7]
	}
	severity := normalizeCEFSeverity(severityRaw)
	extensions := parseCEFExtensions(extensionsRaw)
	displayMessage := name
	if msg := strings.TrimSpace(extensions["msg"]); msg != "" {
		displayMessage = msg
	}
	attrs := map[string]string{
		"cef.version":        version,
		"cef.device_vendor":  vendor,
		"cef.device_product": product,
		"cef.device_version": deviceVersion,
		"cef.signature_id":   signatureID,
		"event.action":       name,
		"event.severity":     severity,
		"event.severity_raw": severityRaw,
		"host.name":          strings.TrimSpace(groups["host"]),
		"syslog.priority":    strings.TrimSpace(groups["priority"]),
		"message":            cefPayload,
	}
	for key, val := range extensions {
		if key == "" {
			continue
		}
		attrs["cef.extension."+key] = val
		if key == "src" {
			attrs["client.address"] = val
		}
		if key == "dst" {
			attrs["destination.address"] = val
		}
		if key == "suser" {
			attrs["source.user"] = val
		}
		if key == "duser" {
			attrs["destination.user"] = val
		}
		if key == "msg" {
			attrs["event.original_message"] = val
		}
	}
	if displayMessage != "" {
		attrs["event.message"] = displayMessage
	}
	outcome := "unknown"
	lowerName := strings.ToLower(name)
	if severity == "ERROR" || strings.Contains(lowerName, "fail") || strings.Contains(lowerName, "denied") {
		outcome = "failure"
	} else if severity == "INFO" {
		outcome = "success"
	}
	attrs["event.outcome"] = outcome
	return &Record{
		Raw:        line,
		Type:       LogTypeCEF,
		Timestamp:  timestamp,
		Severity:   severity,
		Body:       rawLine,
		Attributes: attrs,
	}
}

func parseFluentBitLog(line string) *Record {
	if fluentBitRegex == nil {
		return nil
	}
	match := fluentBitRegex.FindStringSubmatch(strings.TrimSpace(line))
	if match == nil {
		return nil
	}
	groups := matchToMap(fluentBitRegex, match)
	rawMessage := strings.TrimSpace(groups["log"])
	attrs := map[string]string{}
	var envelope map[string]interface{}
	if err := json.Unmarshal([]byte(line), &envelope); err == nil {
		if v, ok := envelope["source"].(string); ok {
			attrs["log.logger"] = strings.TrimSpace(v)
		}
		if v, ok := envelope["container_id"].(string); ok {
			attrs["container.id"] = strings.TrimSpace(v)
		}
		if v, ok := envelope["ecs_cluster"].(string); ok {
			attrs["ecs.cluster"] = strings.TrimSpace(v)
		}
		if v, ok := envelope["ecs_task_definition"].(string); ok {
			attrs["ecs.task_definition"] = strings.TrimSpace(v)
		}
		if v, ok := envelope["ecs_task_arn"].(string); ok {
			attrs["ecs.task_arn"] = strings.TrimSpace(v)
		}
	}
	if parsed, err := parseJSONRecord(strings.TrimSpace(groups["log"])); err == nil {
		if attrs == nil {
			attrs = map[string]string{}
		}
		for k, v := range parsed.Attributes {
			attrs[k] = v
		}
		if parsed.Body != "" {
			rawMessage = parsed.Body
		}
	}
	attrs["container.name"] = strings.TrimSpace(groups["container"])
	attrs["fluentbit.raw"] = line
	attrs["log.date_raw"] = strings.TrimSpace(groups["date"])
	timestamp := normalizeFluentBitTimestamp(groups["date"])
	severity := deriveFluentBitSeverity(rawMessage)
	attrs["message"] = rawMessage
	return &Record{
		Raw:        line,
		Type:       LogTypeFluentBit,
		Timestamp:  timestamp,
		Severity:   severity,
		Body:       rawMessage,
		Attributes: attrs,
	}
}

func parseInfobloxDNSLog(line string) *Record {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return nil
	}
	hasQName := strings.Contains(trimmed, `"QName"`)
	hasRCode := strings.Contains(trimmed, `"RCode"`)
	hasEventTime := strings.Contains(trimmed, `"EventTime"`)
	hasTimestamp := strings.Contains(trimmed, `"Timestamp"`) || strings.Contains(trimmed, `"Nanosec"`)
	if !(hasQName && hasRCode && (hasEventTime || hasTimestamp)) {
		return nil
	}
	payload := trimmed
	if !strings.HasPrefix(payload, "{") {
		payload = "{" + trimmed + "}"
	}

	var raw map[string]interface{}
	if err := json.Unmarshal([]byte(payload), &raw); err != nil {
		return nil
	}

	attrs := make(map[string]string, len(raw))
	for k, v := range raw {
		switch val := v.(type) {
		case string:
			attrs[k] = strings.TrimSpace(val)
		case float64:
			attrs[k] = strconv.FormatFloat(val, 'f', -1, 64)
		case bool:
			attrs[k] = strconv.FormatBool(val)
		default:
			b, _ := json.Marshal(val)
			attrs[k] = string(b)
		}
	}

	timestamp := resolveInfobloxTimestamp(attrs)
	confidence := strings.ToUpper(strings.TrimSpace(attrs["Confidence"]))
	if confidence == "" {
		confidence = "INFO"
	}

	body := strings.TrimSpace(attrs["QName"])
	if device := strings.TrimSpace(attrs["Device"]); device != "" {
		if body != "" {
			body = fmt.Sprintf("%s -> %s", device, body)
		} else {
			body = device
		}
	}
	if body == "" {
		body = trimmed
	}

	return &Record{
		Raw:        line,
		Type:       LogTypeDNSEvent,
		Timestamp:  timestamp,
		Severity:   confidence,
		Body:       body,
		Attributes: attrs,
	}
}

func parseCiscoIOSLog(line string) *Record {
	if ciscoIOSRegex == nil {
		return nil
	}
	match := ciscoIOSRegex.FindStringSubmatch(strings.TrimSpace(line))
	if match == nil {
		return nil
	}
	groups := matchToMap(ciscoIOSRegex, match)
	timestamp := normalizeCiscoTimestamp(groups["timestamp"])
	host := strings.TrimSpace(groups["host"])
	facility := strings.TrimSpace(groups["facility"])
	severityCode := strings.TrimSpace(groups["severity"])
	mnemonic := strings.TrimSpace(groups["mnemonic"])
	message := strings.TrimSpace(groups["message"])

	severity := mapCiscoSeverity(severityCode)
	iface, state := extractCiscoInterfaceState(message)
	outcome := mapCiscoOutcome(state)

	attrs := map[string]string{
		"event.dataset": "cisco_ios",
		"message":       message,
		"event.action":  "interface_state_change",
		"event.reason":  message,
	}
	if timestamp != "" {
		attrs["@timestamp"] = timestamp
	}
	if host != "" {
		attrs["host.name"] = host
	}
	if facility != "" {
		attrs["cisco.facility"] = facility
		attrs["event.provider"] = facility
	}
	if mnemonic != "" {
		attrs["cisco.mnemonic"] = mnemonic
		attrs["event.code"] = mnemonic
	}
	if severity != "" {
		attrs["log.level"] = severity
	}
	if severityCode != "" {
		attrs["event.severity"] = severityCode
	}
	attrs["event.category"] = "network"
	attrs["event.type"] = "state"
	if iface != "" {
		attrs["network.interface.name"] = iface
	}
	if state != "" {
		attrs["event.state"] = strings.ToLower(state)
	}
	if outcome != "" {
		attrs["event.outcome"] = outcome
	}

	record := &Record{
		Raw:        line,
		Type:       LogTypeCiscoIOS,
		Timestamp:  timestamp,
		Severity:   severity,
		Body:       message,
		Attributes: attrs,
	}
	return record
}

func parseSyslogRFC5424(line string, ctx *detectorContext) *Record {
	if syslogRFC5424Regex == nil {
		return nil
	}
	match := syslogRFC5424Regex.FindStringSubmatch(strings.TrimSpace(line))
	if match == nil {
		return nil
	}
	groups := matchToMap(syslogRFC5424Regex, match)
	pri := strings.TrimSpace(groups["pri"])
	version := strings.TrimSpace(groups["version"])
	timestamp := normalizeTimestamp(groups["timestamp"])
	host := strings.TrimSpace(groups["host"])
	app := strings.TrimSpace(groups["app"])
	procid := strings.TrimSpace(groups["procid"])
	msgid := strings.TrimSpace(groups["msgid"])
	message := strings.TrimSpace(groups["message"])

	attrs := map[string]string{
		"message":       message,
		"event.dataset": "syslog",
	}
	if pri != "" {
		if val, err := strconv.Atoi(pri); err == nil {
			attrs["log.syslog.priority"] = pri
			attrs["log.level"] = mapSyslogRFCSeverity(val)
		}
	}
	if version != "" {
		attrs["log.syslog.version"] = version
	}
	if timestamp != "" {
		attrs["@timestamp"] = timestamp
	}
	if host != "" {
		attrs["host.name"] = host
	}
	if app != "" {
		attrs["process.name"] = app
	}
	if procid != "" && procid != "-" {
		attrs["process.pid"] = procid
	}
	if msgid != "" && msgid != "-" {
		attrs["event.code"] = msgid
	}

	if ctx != nil {
		if proc := attrs["process.name"]; proc != "" {
			ctx.syslogProcCount[proc]++
		}
	}

	return &Record{
		Raw:        line,
		Type:       LogTypeSyslog,
		Timestamp:  timestamp,
		Severity:   attrs["log.level"],
		Body:       message,
		Attributes: attrs,
	}
}

func parseApacheErrorLog(line string) *Record {
	if apacheErrorRegex == nil {
		return nil
	}
	match := apacheErrorRegex.FindStringSubmatch(strings.TrimSpace(line))
	if match == nil {
		return nil
	}
	groups := matchToMap(apacheErrorRegex, match)
	timestamp := normalizeApacheErrorTimestamp(groups["timestamp"])
	module := strings.TrimSpace(groups["module"])
	level := strings.ToUpper(strings.TrimSpace(groups["level"]))
	pid := strings.TrimSpace(groups["pid"])
	tid := strings.TrimSpace(groups["tid"])
	client := strings.TrimSpace(groups["client"])
	message := strings.TrimSpace(groups["message"])

	attrs := map[string]string{
		"message":        message,
		"event.dataset":  "apache_error",
		"event.category": "web",
		"event.type":     "error",
	}
	if timestamp != "" {
		attrs["@timestamp"] = timestamp
	}
	if module != "" {
		attrs["apache.module"] = module
	}
	if level != "" {
		attrs["log.level"] = level
	}
	if pid != "" {
		attrs["process.pid"] = pid
	}
	if tid != "" {
		attrs["process.thread.id"] = tid
	}
	if client != "" {
		attrs["client.address"] = client
	}

	return &Record{
		Raw:        line,
		Type:       LogTypeApacheError,
		Timestamp:  timestamp,
		Severity:   level,
		Body:       message,
		Attributes: attrs,
	}
}

func parseLEEFLog(line string) *Record {
	return buildLEEFRecord(line, "", "")
}

func buildLEEFRecord(rawLine, payload, hostOverride string) *Record {
	trimmedPayload := strings.TrimSpace(payload)
	trimmedRaw := strings.TrimSpace(rawLine)
	if trimmedPayload == "" {
		trimmedPayload = trimmedRaw
	}
	idx := strings.Index(trimmedPayload, "LEEF:")
	if idx == -1 {
		return nil
	}
	trimmedPayload = trimmedPayload[idx:]
	if leefRegex == nil {
		return nil
	}
	match := leefRegex.FindStringSubmatch(trimmedPayload)
	if match == nil {
		return nil
	}
	groups := matchToMap(leefRegex, match)
	version := strings.TrimPrefix(groups["leefVersion"], "LEEF:")
	vendor := strings.TrimSpace(groups["vendor"])
	product := strings.TrimSpace(groups["product"])
	productVersion := strings.TrimSpace(groups["prodVersion"])
	eventID := strings.TrimSpace(groups["eventID"])
	body := groups["body"]

	message := ""
	var kvPairs []string
	if body != "" {
		parts := strings.Split(body, "\t")
		if len(parts) > 0 {
			message = strings.TrimSpace(parts[0])
		}
		if len(parts) > 1 {
			kvPairs = parts[1:]
		}
	}

	attrs := map[string]string{
		"message":       message,
		"event.dataset": "leef",
	}
	if version != "" {
		attrs["leef.version"] = version
	}
	if vendor != "" {
		attrs["leef.vendor"] = vendor
	}
	if product != "" {
		attrs["leef.product"] = product
	}
	if productVersion != "" {
		attrs["leef.product_version"] = productVersion
	}
	if eventID != "" {
		attrs["event.code"] = eventID
	}
	for _, pair := range kvPairs {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		if eq := strings.Index(pair, "="); eq != -1 {
			key := strings.TrimSpace(pair[:eq])
			value := strings.TrimSpace(pair[eq+1:])
			if key != "" && value != "" {
				attrs[key] = value
			}
		}
	}
	if hostOverride != "" {
		attrs["host.name"] = hostOverride
	}
	applyLEEFAliases(attrs)

	return &Record{
		Raw:        rawLine,
		Type:       LogTypeLEEF,
		Body:       message,
		Attributes: attrs,
		Timestamp:  attrs["@timestamp"],
		Severity:   attrs["log.level"],
	}
}

func parseCSVFirewallLog(line string) *Record {
	if csvFirewallRegex == nil {
		return nil
	}
	trimmed := strings.TrimSpace(line)
	if !csvFirewallRegex.MatchString(trimmed) {
		return nil
	}
	reader := csv.NewReader(strings.NewReader(trimmed))
	reader.FieldsPerRecord = -1
	record, err := reader.Read()
	if err != nil || len(record) < 10 {
		return nil
	}

	idxVal := func(i int) string {
		if i < len(record) {
			return strings.TrimSpace(record[i])
		}
		return ""
	}

	timestamp := normalizeCSVFirewallTimestamp(idxVal(0))
	user := idxVal(1)
	actionRaw := idxVal(15)
	action := strings.ToLower(actionRaw)
	if action == "" {
		action = "unknown"
	}

	outcome := outcomeFromAction(actionRaw)
	severity := "WARN"
	switch outcome {
	case "failure":
		severity = "ERROR"
	case "success":
		severity = "INFO"
	}

	sourceIP := idxVal(8)
	destIP := idxVal(9)
	sourcePort := idxVal(13)
	application := idxVal(14)

	body := fmt.Sprintf("%s %s:%s -> %s (%s)", strings.Title(action), sourceIP, sourcePort, destIP, application)
	body = strings.TrimSpace(body)
	if body == "" {
		body = trimmed
	}

	attrs := map[string]string{
		"event.dataset":   "zscaler_firewall",
		"event.category":  "network",
		"event.type":      "connection",
		"event.action":    action,
		"event.outcome":   outcome,
		"log.level":       severity,
		"observer.vendor": "Zscaler",
	}

	if timestamp != "" {
		attrs["@timestamp"] = timestamp
	}
	if user != "" {
		attrs["user.email"] = user
		if at := strings.Index(user, "@"); at > 0 {
			attrs["user.name"] = user[:at]
		} else {
			attrs["user.name"] = user
		}
	}
	if dept := idxVal(2); dept != "" {
		attrs["user.department"] = dept
	}
	if location := idxVal(3); location != "" {
		attrs["observer.geo.name"] = location
	}
	if sourceIP != "" {
		attrs["source.ip"] = sourceIP
	}
	if destIP != "" {
		attrs["destination.ip"] = destIP
	}
	if natSrc := idxVal(10); natSrc != "" {
		attrs["source.nat.ip"] = natSrc
	}
	if natDst := idxVal(11); natDst != "" {
		attrs["destination.nat.ip"] = natDst
	}
	if edgeIP := idxVal(12); edgeIP != "" {
		attrs["observer.ip"] = edgeIP
	}
	if sourcePort != "" {
		attrs["source.port"] = sourcePort
	}
	if application != "" {
		attrs["network.application"] = application
	}
	if proto := strings.ToLower(idxVal(19)); proto != "" {
		attrs["network.protocol"] = proto
	}
	if transport := strings.ToLower(idxVal(21)); transport != "" {
		attrs["network.transport"] = transport
	}
	if country := idxVal(23); country != "" {
		attrs["destination.geo.country_name"] = country
	}
	if totalBytes := idxVal(24); totalBytes != "" {
		if bytes, err := strconv.ParseInt(totalBytes, 10, 64); err == nil {
			attrs["network.bytes"] = strconv.FormatInt(bytes, 10)
		}
	}
	if observerName := idxVal(25); observerName != "" {
		attrs["observer.name"] = observerName
	}
	if val := idxVal(26); val != "" {
		if parsed, err := strconv.ParseInt(val, 10, 64); err == nil {
			attrs["source.bytes"] = strconv.FormatInt(parsed, 10)
		}
	}
	if val := idxVal(27); val != "" {
		if parsed, err := strconv.ParseInt(val, 10, 64); err == nil {
			attrs["destination.bytes"] = strconv.FormatInt(parsed, 10)
		}
	}
	if val := idxVal(28); val != "" {
		if parsed, err := strconv.ParseInt(val, 10, 64); err == nil {
			attrs["source.packets"] = strconv.FormatInt(parsed, 10)
		}
	}
	if val := idxVal(29); val != "" {
		if parsed, err := strconv.ParseInt(val, 10, 64); err == nil {
			attrs["destination.packets"] = strconv.FormatInt(parsed, 10)
		}
	}
	if val := idxVal(30); val != "" {
		if nanos := secondsToNanoseconds(val); nanos != "" {
			attrs["event.duration"] = nanos
		}
	}
	if rule := idxVal(31); rule != "" {
		attrs["rule.name"] = rule
	}
	if ruleCategory := idxVal(32); ruleCategory != "" {
		attrs["rule.category"] = ruleCategory
	}
	if policy := idxVal(33); policy != "" {
		attrs["policy.name"] = policy
	}
	if organization := idxVal(34); organization != "" {
		attrs["observer.organization.name"] = organization
	}
	if domain := idxVal(35); domain != "" {
		attrs["destination.domain"] = domain
	}
	if policyType := idxVal(20); policyType != "" {
		attrs["zscaler.policy.engine"] = policyType
	}
	if zone := idxVal(22); zone != "" {
		attrs["zscaler.location.type"] = zone
	}
	if idxVal(4) != "" {
		attrs["zscaler.department.id"] = idxVal(4)
	}
	if idxVal(5) != "" {
		attrs["zscaler.location.id"] = idxVal(5)
	}
	if idxVal(6) != "" {
		attrs["zscaler.source.segment"] = idxVal(6)
	}
	if idxVal(7) != "" {
		attrs["zscaler.destination.segment"] = idxVal(7)
	}
	if idxVal(16) != "" {
		attrs["zscaler.rule.enforced"] = strings.ToLower(idxVal(16))
	}
	if idxVal(17) != "" {
		attrs["zscaler.rule.logged"] = strings.ToLower(idxVal(17))
	}
	if idxVal(18) != "" {
		attrs["zscaler.rule.alerted"] = strings.ToLower(idxVal(18))
	}

	return &Record{
		Raw:        line,
		Type:       LogTypeCSVFirewall,
		Timestamp:  timestamp,
		Severity:   severity,
		Body:       body,
		Attributes: attrs,
	}
}

func parseHTTPResponseError(line string) *Record {
	if httpResponseErrorRegex == nil {
		return nil
	}
	match := httpResponseErrorRegex.FindStringSubmatch(strings.TrimSpace(line))
	if match == nil {
		return nil
	}
	groups := matchToMap(httpResponseErrorRegex, match)
	status := strings.TrimSpace(groups["status"])
	message := strings.TrimSpace(groups["message"])
	code, _ := strconv.Atoi(status)
	severity := "INFO"
	switch {
	case code >= 500:
		severity = "ERROR"
	case code >= 400:
		severity = "WARN"
	}
	if message == "" {
		message = "Caught HttpResponse"
	}
	attrs := map[string]string{
		"http.response.status_code": status,
		"error.message":             message,
		"retry.allowed":             "false",
	}
	return &Record{
		Raw:        line,
		Type:       LogTypeHTTPClient,
		Severity:   severity,
		Body:       message,
		Attributes: attrs,
	}
}

func parseKubernetesEvent(line string) *Record {
	if kubernetesEventRegex == nil {
		return nil
	}
	match := kubernetesEventRegex.FindStringSubmatch(line)
	if match == nil {
		return nil
	}
	groups := matchToMap(kubernetesEventRegex, match)
	severity := strings.ToUpper(strings.TrimSpace(groups["severity"]))
	attrs := map[string]string{
		"k8s.pod.uid": strings.TrimSpace(groups["pod"]),
		"log.level":   severity,
		"message":     strings.TrimSpace(groups["message"]),
	}
	return &Record{
		Raw:        line,
		Type:       LogTypeKubernetes,
		Timestamp:  normalizeTimestamp(groups["timestamp"]),
		Severity:   severity,
		Body:       groups["message"],
		Attributes: attrs,
	}
}

func parseJavaApplicationLog(line string) *Record {
	if javaAppRegex == nil {
		return nil
	}
	match := javaAppRegex.FindStringSubmatch(line)
	if match == nil {
		return nil
	}
	groups := matchToMap(javaAppRegex, match)
	severity := strings.ToUpper(strings.TrimSpace(groups["level"]))
	attrs := map[string]string{
		"process.thread.name": strings.TrimSpace(groups["thread"]),
		"log.logger":          strings.TrimSpace(groups["logger"]),
		"log.level":           severity,
		"message":             strings.TrimSpace(groups["message"]),
	}
	return &Record{
		Raw:        line,
		Type:       LogTypeJava,
		Timestamp:  normalizeTimestamp(groups["timestamp"]),
		Severity:   severity,
		Body:       groups["message"],
		Attributes: attrs,
	}
}

func parseSecurityAlert(line string) *Record {
	if securityAlertRegex == nil {
		return nil
	}
	match := securityAlertRegex.FindStringSubmatch(line)
	if match == nil {
		return nil
	}
	groups := matchToMap(securityAlertRegex, match)
	attrs := map[string]string{
		"priority": strings.TrimSpace(groups["priority"]),
		"message":  strings.TrimSpace(groups["message"]),
	}
	if detail := securityDetailRegex.FindStringSubmatch(groups["message"]); detail != nil {
		detailGroups := matchToMap(securityDetailRegex, detail)
		if v := detailGroups["src_ip"]; v != "" {
			attrs["source.ip"] = v
		}
		if v := detailGroups["dst_ip"]; v != "" {
			attrs["destination.ip"] = v
		}
		if v := detailGroups["sid"]; v != "" {
			attrs["signature.id"] = v
		}
	}
	return &Record{
		Raw:        line,
		Type:       LogTypeSecurity,
		Timestamp:  normalizeTimestamp(groups["timestamp"]),
		Severity:   "ALERT",
		Body:       groups["message"],
		Attributes: attrs,
	}
}

func parseObjectStorageLog(line string) *Record {
	if objectStorageRegex == nil {
		return nil
	}
	match := objectStorageRegex.FindStringSubmatch(line)
	if match == nil {
		return nil
	}
	groups := matchToMap(objectStorageRegex, match)
	attrs := map[string]string{
		"bucket":                    strings.TrimSpace(groups["bucket"]),
		"http.request.method":       strings.TrimSpace(groups["method"]),
		"url.path":                  strings.TrimSpace(groups["path"]),
		"enduser.id":                strings.TrimSpace(groups["user"]),
		"http.response.status_code": strings.TrimSpace(groups["status"]),
		"status_text":               strings.TrimSpace(groups["status_text"]),
		"bytes_sent":                strings.TrimSpace(groups["bytes"]),
	}
	statusCode, _ := strconv.Atoi(groups["status"])
	severity := "INFO"
	if statusCode >= 500 {
		severity = "ERROR"
	} else if statusCode >= 400 {
		severity = "WARN"
	}
	body := fmt.Sprintf("%s %s -> %s", groups["method"], groups["path"], groups["status"])
	return &Record{
		Raw:        line,
		Type:       LogTypeObjectStore,
		Timestamp:  normalizeTimestamp(groups["timestamp"]),
		Severity:   severity,
		Body:       body,
		Attributes: attrs,
	}
}

func parseKeyValueLog(line string) *Record {
	matches := leadingTimestampRegex.FindStringSubmatch(line)
	if matches == nil {
		return nil
	}
	ts := normalizeTimestamp(matches[1])
	rest := strings.TrimSpace(line[len(matches[0]):])
	if rest == "" {
		return nil
	}
	service := ""
	if idx := strings.Index(rest, " "); idx != -1 {
		serviceToken := strings.TrimSpace(rest[:idx])
		rest = strings.TrimSpace(rest[idx+1:])
		if strings.HasSuffix(serviceToken, ":") {
			serviceToken = strings.TrimSuffix(serviceToken, ":")
		}
		service = serviceToken
	}
	matchesKV := keyValuePairRegex.FindAllStringSubmatch(rest, -1)
	if len(matchesKV) == 0 {
		return nil
	}
	firstMatch := matchesKV[0][0]
	firstIdx := strings.Index(rest, firstMatch)
	prefix := ""
	if firstIdx > 0 {
		prefix = strings.TrimSpace(rest[:firstIdx])
	}
	attrs := map[string]string{}
	if service != "" {
		attrs["service"] = service
	}
	for _, m := range matchesKV {
		key := m[1]
		value := m[2]
		if strings.HasPrefix(value, "\"") && strings.HasSuffix(value, "\"") {
			if unquoted, err := strconv.Unquote(value); err == nil {
				value = unquoted
			} else {
				value = strings.Trim(value, "\"")
			}
		}
		attrs[key] = value
	}
	if prefix != "" {
		attrs["result"] = prefix
	}
	severity := strings.ToUpper(attrs["status"])
	if severity == "" {
		severity = strings.ToUpper(attrs["result"])
	}
	return &Record{
		Raw:        line,
		Type:       LogTypeKeyValue,
		Timestamp:  ts,
		Severity:   severity,
		Body:       rest,
		Attributes: attrs,
	}
}

func extractExtendedSyslogAttributes(match []string) map[string]string {
	groups := matchToMap(syslogExtendedRegex, match)
	message := strings.TrimSpace(groups["body"])
	host := strings.TrimSpace(groups["host"])
	process := strings.TrimSpace(groups["process"])
	pid := strings.TrimSpace(groups["pid"])
	timestamp := normalizeTimestamp(groups["tsFull"])
	severity := deriveSyslogSeverity(message)

	attrs := map[string]string{
		"host.name":    host,
		"process.name": process,
		"message":      message,
		"log.level":    severity,
	}
	if pid != "" {
		attrs["process.pid"] = pid
	}
	if timestamp != "" {
		attrs["@timestamp"] = timestamp
	}
	return attrs
}

func matchToMap(re *regexp.Regexp, match []string) map[string]string {
	result := make(map[string]string)
	names := re.SubexpNames()
	for i, name := range names {
		if i == 0 || name == "" {
			continue
		}
		result[name] = match[i]
	}
	return result
}

func normalizeTimestamp(ts string) string {
	ts = strings.TrimSpace(ts)
	if ts == "" {
		return ""
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.000",
		"2006-01-02 15:04:05",
	}
	for _, layout := range layouts {
		if parsed, err := time.Parse(layout, ts); err == nil {
			return parsed.UTC().Format(time.RFC3339)
		}
	}
	return ts
}

func parseHTTPVersion(proto string) string {
	if strings.HasPrefix(proto, "HTTP/") && len(proto) > len("HTTP/") {
		return strings.TrimPrefix(proto, "HTTP/")
	}
	return ""
}

func buildPipelineBlueprint(sampleID string, result *Result) *PipelineBlueprint {
	statements := collectNormalizationStatements(result)
	if len(statements) == 0 {
		return nil
	}

	config := formatCollectorConfig(result.DetectedTypes, "normalize", statements)

	description := fmt.Sprintf("Generated from sample %q; includes %d normalization statements and starter OpenTelemetry Collector receivers, processors, exporters, and logs pipeline wiring.", sampleID, len(statements))

	return &PipelineBlueprint{
		Title:       "OTel Collector Normalization Config",
		Description: description,
		Config:      config,
	}
}

func buildOCSFPipeline(sampleID string, result *Result) *PipelineBlueprint {
	baseStatements := []string{
		`set(attributes["ocsf.event.type"], attributes["record.type"]) where attributes["ocsf.event.type"] == nil and IsString(attributes["record.type"])`,
		`set(attributes["ocsf.event.class_name"], attributes["event.category"]) where attributes["ocsf.event.class_name"] == nil and IsString(attributes["event.category"])`,
		`set(attributes["ocsf.severity"], attributes["log.level"]) where attributes["ocsf.severity"] == nil and IsString(attributes["log.level"])`,
	}
	normStatements := collectNormalizationStatements(result)
	statements := uniqueStatements(append(baseStatements, normStatements...))
	if len(statements) == 0 {
		return nil
	}

	config := formatCollectorConfig(result.DetectedTypes, "ocsf", statements)

	description := fmt.Sprintf("Suggested OCSF-oriented OpenTelemetry Collector pipeline generated from sample %q.", sampleID)

	return &PipelineBlueprint{
		Title:       "OTel Collector OCSF Config",
		Description: description,
		Config:      config,
	}
}

func hasType(list []LogType, target LogType) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func typeNames(list []LogType) []string {
	if len(list) == 0 {
		return []string{"unknown"}
	}
	names := make([]string, len(list))
	for i, t := range list {
		names[i] = string(t)
	}
	return names
}

func escapeYAMLText(text string) string {
	text = strings.ReplaceAll(text, "\n", " ")
	text = strings.ReplaceAll(text, "\"", "\\\"")
	return "\"" + text + "\""
}

type ottlBlock struct {
	Name       string
	When       string
	Statements []string
}

func buildOTTLBlocks(result *Result) []ottlBlock {
	if result == nil {
		return nil
	}
	var blocks []ottlBlock
	for _, logType := range result.DetectedTypes {
		fields := fieldsForType(result.FieldCatalog, result.FieldOrigins, logType)
		if len(fields) == 0 {
			continue
		}
		statements := generateStatementsForType(fields, logType)
		if len(statements) == 0 {
			continue
		}
		blocks = append(blocks, ottlBlock{
			Name:       fmt.Sprintf("%s_field_catalog", logType),
			When:       string(logType),
			Statements: statements,
		})
	}
	return blocks
}

func fieldsForType(catalog []string, origins map[string][]LogType, target LogType) []string {
	var out []string
	for _, field := range catalog {
		if containsType(origins[field], target) {
			out = append(out, field)
		}
	}
	return out
}

func generateStatementsForType(fields []string, logType LogType) []string {
	var statements []string
	detectorPattern := patternForLogType(logType)
	if logType == LogTypeWindows {
		detectorPattern = ""
	}
	if logType == LogTypeDNSEvent || logType == LogTypeCloudTrail {
		detectorPattern = ""
	}
	apachePatternPrefaceAdded := false
	httpJSONPrefaceAdded := false
	httpPatternPrefaceAdded := false
	jsonPrefaceAdded := false
	cloudTrailPrefaceAdded := false
	syslogPrefaceAdded := false
	cefPrefaceAdded := false
	ciscoPrefaceAdded := false
	leefPrefaceAdded := false
	windowsPrefaceAdded := false
	windowsXMLPrefaceAdded := false
	windowsJSONPrefaceAdded := false
	for _, field := range fields {
		if field == "" {
			continue
		}

		switch logType {
		case LogTypeApacheError:
			if !apachePatternPrefaceAdded {
				statements = append(statements, "// Apache Error Format")
				basePattern := apacheErrorPattern
				if strings.TrimSpace(basePattern) != "" {
					stmt := fmt.Sprintf(
						`set(attributes, ExtractPatterns(body, "%s")) where IsMatch(body, %s)`,
						escapeRegexPattern(basePattern),
						ottlStringLiteral(basePattern),
					)
					statements = append(statements, stmt)
				}
				apachePatternPrefaceAdded = true
			}
			continue
		case LogTypeSyslog:
			if !syslogPrefaceAdded {
				statements = append(statements, "// Syslog Format")
				statements = append(statements,
					fmt.Sprintf(`set(attributes, ExtractPatterns(body, "%s")) where IsMatch(body, %s)`, escapeRegexPattern(syslogPattern), ottlStringLiteral(syslogPattern)),
					fmt.Sprintf(`set(attributes, ExtractPatterns(body, "%s")) where IsMatch(body, %s)`, escapeRegexPattern(syslogExtendedPattern), ottlStringLiteral(syslogExtendedPattern)),
					fmt.Sprintf(`set(attributes, ExtractPatterns(body, "%s")) where IsMatch(body, %s)`, escapeRegexPattern(syslogBSDPattern), ottlStringLiteral(syslogBSDPattern)),
					fmt.Sprintf(`set(attributes, ExtractPatterns(body, "%s")) where IsMatch(body, %s)`, escapeRegexPattern(syslogRFC5424Pattern), ottlStringLiteral(syslogRFC5424Pattern)),
				)
				syslogPrefaceAdded = true
			}
			continue
		case LogTypeJSON:
			if !jsonPrefaceAdded {
				statements = append(statements, `set(attributes, ParseJSON(body)) where ParseJSON(body) != nil and IsMap(ParseJSON(body))`)
				jsonPrefaceAdded = true
			}
			jsonKey := jsonKeyForField(field)
			if jsonKey != "" {
				sourceExpr := fmt.Sprintf(`attributes["%s"]`, jsonKey)
				stmt := fmt.Sprintf(`set(attributes["%[1]s"], %s) where attributes["%[1]s"] == nil and %s != nil`, field, sourceExpr, sourceExpr)
				statements = append(statements, stmt)
			}
			continue
		case LogTypeCloudTrail:
			if !cloudTrailPrefaceAdded {
				statements = append(statements, "// AWS CloudTrail JSON")
				statements = append(statements, `set(attributes, ParseJSON(body)) where ParseJSON(body) != nil and IsMap(ParseJSON(body))`)
				cloudTrailPrefaceAdded = true
			}
			// fall through to generic extractor handling
		case LogTypeCEF:
			if !cefPrefaceAdded {
				statements = append(statements, "// CEF Format")
				statements = append(statements,
					fmt.Sprintf(`set(attributes, ExtractPatterns(body, "%s")) where IsMatch(body, %s)`, escapeRegexPattern(cefSyslogPattern), ottlStringLiteral(cefSyslogPattern)),
				)
				cefPrefaceAdded = true
			}
			continue
		case LogTypeHTTPAccess, LogTypeNginxIngress:
			if !httpPatternPrefaceAdded {
				statements = append(statements, "// Common Log Format")
				stmtApache := fmt.Sprintf(
					`set(attributes, ExtractPatterns(body, "%s")) where IsMatch(body, %s)`,
					escapeRegexPattern(apacheErrorPattern),
					ottlStringLiteral(apacheErrorPattern),
				)
				stmtCLF := fmt.Sprintf(
					`set(attributes, ExtractPatterns(body, "%s")) where IsMatch(body, %s)`,
					escapeRegexPattern(httpAccessPattern),
					ottlStringLiteral(httpAccessPattern),
				)
				statements = append(statements, stmtApache, stmtCLF)
				httpPatternPrefaceAdded = true
			}
			if !httpJSONPrefaceAdded {
				statements = append(statements, `set(attributes, ParseJSON(body)) where ParseJSON(body) != nil and IsMap(ParseJSON(body))`)
				httpJSONPrefaceAdded = true
			}
			if jsonKey := jsonKeyForField(field); jsonKey != "" {
				sourceExpr := fmt.Sprintf(`attributes["%s"]`, jsonKey)
				stmt := fmt.Sprintf(`set(attributes["%[1]s"], %s) where attributes["%[1]s"] == nil and %s != nil`, field, sourceExpr, sourceExpr)
				statements = append(statements, stmt)
			}
			continue
		case LogTypeCiscoIOS:
			if !ciscoPrefaceAdded {
				statements = append(statements, "// Cisco IOS Format")
				statements = append(statements,
					fmt.Sprintf(`set(attributes, ExtractPatterns(body, "%s")) where IsMatch(body, %s)`, escapeRegexPattern(ciscoIOSPattern), ottlStringLiteral(ciscoIOSPattern)),
				)
				ciscoPrefaceAdded = true
			}
			continue
		case LogTypeLEEF:
			if !leefPrefaceAdded {
				statements = append(statements, "// LEEF Format")
				statements = append(statements,
					fmt.Sprintf(`set(attributes, ExtractPatterns(body, "%s")) where IsMatch(body, %s)`, escapeRegexPattern(leefPattern), ottlStringLiteral(leefPattern)),
					fmt.Sprintf(`set(attributes, ExtractPatterns(body, "%s")) where IsMatch(body, %s)`, escapeRegexPattern(leefSyslogPattern), ottlStringLiteral(leefSyslogPattern)),
					fmt.Sprintf(`set(attributes, ExtractPatterns(body, "%s")) where IsMatch(body, %s)`, escapeRegexPattern(leefHostPattern), ottlStringLiteral(leefHostPattern)),
				)
				leefPrefaceAdded = true
			}
			continue
		case LogTypeWindows:
			if !windowsPrefaceAdded {
				statements = append(statements, `set(attributes, ParseKeyValue(body, ":", "\n")) where ParseKeyValue(body, ":", "\n") != nil`)
				windowsPrefaceAdded = true
			}
			// allow fallbacks below
		case LogTypeWindowsXML:
			if !windowsXMLPrefaceAdded {
				statements = append(statements, "// Windows XML Format")
				statements = append(statements, buildWindowsXMLStatements(detectorPattern)...)
				windowsXMLPrefaceAdded = true
			}
			continue
		case LogTypeWindowsJSON:
			if !windowsJSONPrefaceAdded {
				statements = append(statements, "// Windows JSON Format")
				statements = append(statements, buildWindowsJSONStatements(detectorPattern)...)
				windowsJSONPrefaceAdded = true
			}
			continue
		case LogTypeKubernetes, LogTypeJava, LogTypeKeyValue, LogTypeSecurity, LogTypeObjectStore, LogTypeCMS:
			continue
		}

		spec, ok := fieldExtractorFor(logType, field)
		if logType == LogTypeWindows {
			if fallbackSpecs, exists := windowsExportFallbacks[field]; exists {
				fallbackStatements := buildWindowsFallbackStatements(field, fallbackSpecs, detectorPattern)
				if len(fallbackStatements) > 0 {
					statements = append(statements, fallbackStatements...)
				}
			}
			continue
		}
		if !ok || spec.pattern == "" {
			continue
		}

		expr := ""
		conditions := []string{
			fmt.Sprintf(`attributes["%s"] == nil`, field),
		}
		switch spec.method {
		case "json":
			expr = spec.pattern
			conditions = append(conditions, fmt.Sprintf(`%s != nil`, spec.pattern))
		default:
			if strings.HasPrefix(spec.pattern, "ParseJSON(") || strings.HasPrefix(spec.pattern, "attributes") {
				expr = spec.pattern
				conditions = append(conditions, fmt.Sprintf(`%s != nil`, spec.pattern))
			} else {
				expr = fmt.Sprintf(`ExtractPatterns(body, "%s")["%s"]`, escapeRegexPattern(spec.pattern), spec.alias)
				conditions = append(conditions, fmt.Sprintf(`IsMatch(body, %s)`, ottlStringLiteral(spec.pattern)))
			}
		}
		if logType == LogTypeDNSEvent && field == "client.address" {
			const fallbackPattern = `(?:^|,|\{)\s*"Device"\s*:\s*"(?P<client_address_device>[^"]*)"`
			fallbackExpr := fmt.Sprintf(`ExtractPatterns(body, "%s")["client_address_device"]`, escapeRegexPattern(fallbackPattern))
			fallbackConditions := []string{
				`attributes["client.address"] == nil`,
				fmt.Sprintf(`IsMatch(body, %s)`, ottlStringLiteral(fallbackPattern)),
			}
			if detectorPattern != "" {
				fallbackConditions = append(fallbackConditions, fmt.Sprintf(`IsMatch(body, %s)`, ottlStringLiteral(detectorPattern)))
			}
			fallbackStmt := fmt.Sprintf(`set(attributes["client.address"], %s) where %s`, fallbackExpr, strings.Join(fallbackConditions, " and "))
			statements = append(statements, fallbackStmt)
		}
		if detectorPattern != "" {
			conditions = append(conditions, fmt.Sprintf(`IsMatch(body, %s)`, ottlStringLiteral(detectorPattern)))
		}
		if logType == LogTypeCloudTrail {
			conditions = append(conditions, `attributes["awsRegion"] != nil`)
		}
		stmt := fmt.Sprintf(`set(attributes["%[1]s"], %s) where %s`, field, expr, strings.Join(conditions, " and "))
		statements = append(statements, stmt)
	}
	return statements
}

func sanitizeAlias(field string) string {
	var (
		b              strings.Builder
		prevUnderscore bool
	)
	for _, r := range field {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r):
			b.WriteRune(unicode.ToLower(r))
			prevUnderscore = false
		default:
			if !prevUnderscore {
				b.WriteRune('_')
				prevUnderscore = true
			}
		}
	}
	alias := strings.Trim(b.String(), "_")
	if alias == "" {
		return "value"
	}
	return alias
}

func collectNormalizationStatements(result *Result) []string {
	if result == nil {
		return nil
	}
	blocks := buildOTTLBlocks(result)
	var statements []string
	for _, block := range blocks {
		statements = append(statements, block.Statements...)
	}
	return sanitizeOTTLStatements(uniqueStatements(statements))
}

func persistNewFields(fields []string) {
	if len(fields) == 0 {
		return
	}

	var candidates []string
	for _, field := range fields {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		if _, exists := ecsFieldSet[field]; exists {
			continue
		}
		candidates = append(candidates, field)
	}

	if len(candidates) == 0 {
		return
	}

	fieldCatalogMutex.Lock()
	defer fieldCatalogMutex.Unlock()

	path := resolveFieldCatalogPath()
	fieldCatalogPath = path

	if fieldCatalogHeader == nil || len(fieldCatalogHeader) == 0 {
		setFieldCatalogHeader(defaultFieldHeaderSet)
	}

	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if err := initializeFieldCatalog(path); err != nil {
			return
		}
	}

	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	for _, field := range candidates {
		row := make([]string, len(fieldCatalogHeader))
		if len(row) == 0 {
			row = []string{field}
		} else {
			if fieldColumnIndex >= 0 && fieldColumnIndex < len(row) {
				row[fieldColumnIndex] = field
			} else {
				row[0] = field
			}
			if fieldSetColumnIndex >= 0 && fieldSetColumnIndex < len(row) {
				row[fieldSetColumnIndex] = "dynamic"
			}
		}
		if err := writer.Write(row); err != nil {
			continue
		}
		ecsFieldSet[field] = struct{}{}
		if sanitized := sanitizeKeyForLookup(field); sanitized != "" {
			ecsFieldLookup[sanitized] = field
		}
	}
	writer.Flush()
}

func ensureFieldExtractor(logType LogType, field, method, expression, alias string) {
	ltString := strings.TrimSpace(string(logType))
	field = strings.TrimSpace(field)
	expression = strings.TrimSpace(expression)
	if ltString == "" || field == "" || expression == "" {
		return
	}
	if method == "" {
		method = "regex"
	} else {
		method = strings.ToLower(method)
	}
	if method != "regex" && method != "json" {
		return
	}
	lt := LogType(ltString)

	fieldExtractorMutex.Lock()
	defer fieldExtractorMutex.Unlock()

	if _, ok := fieldExtractorRegistry[lt]; !ok {
		fieldExtractorRegistry[lt] = make(map[string]fieldExtractorSpec)
	}
	if alias == "" {
		alias = sanitizeAlias(field)
	}

	existing, exists := fieldExtractorRegistry[lt][field]
	if exists && existing.pattern == expression && existing.alias == alias {
		return
	}
	fieldExtractorRegistry[lt][field] = fieldExtractorSpec{
		method:  method,
		pattern: expression,
		alias:   alias,
	}

	path := resolveFieldExtractorPath()
	fieldExtractorPath = path

	if fieldExtractorHeader == nil || len(fieldExtractorHeader) == 0 {
		setFieldExtractorHeader(defaultFieldExtractorHeader)
	}

	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if err := initializeFieldExtractorFile(path); err != nil {
			return
		}
	}

	_ = writeFieldExtractorFileLocked(path)
}

func setExtractorColumn(row []string, idx int, value string) {
	if idx >= 0 && idx < len(row) {
		row[idx] = value
		return
	}
}

func writeFieldExtractorFileLocked(path string) error {
	if fieldExtractorHeader == nil || len(fieldExtractorHeader) == 0 {
		setFieldExtractorHeader(defaultFieldExtractorHeader)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}

	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	if err := writer.Write(fieldExtractorHeader); err != nil {
		return err
	}

	logTypes := make([]string, 0, len(fieldExtractorRegistry))
	for lt := range fieldExtractorRegistry {
		logTypes = append(logTypes, string(lt))
	}
	sort.Strings(logTypes)

	for _, ltString := range logTypes {
		lt := LogType(ltString)
		fields := fieldExtractorRegistry[lt]
		fieldNames := make([]string, 0, len(fields))
		for name := range fields {
			fieldNames = append(fieldNames, name)
		}
		sort.Strings(fieldNames)

		for _, field := range fieldNames {
			spec := fields[field]
			row := make([]string, len(fieldExtractorHeader))
			setExtractorColumn(row, extractorLogTypeIndex, ltString)
			setExtractorColumn(row, extractorFieldIndex, field)
			setExtractorColumn(row, extractorMethodIndex, "regex")
			setExtractorColumn(row, extractorExpressionIndex, spec.pattern)
			setExtractorColumn(row, extractorAliasIndex, spec.alias)
			if err := writer.Write(row); err != nil {
				return err
			}
		}
	}

	writer.Flush()
	return writer.Error()
}

func registerDefaultExtractors() {
	for field, pattern := range httpRegexPatterns {
		ensureFieldExtractor(LogTypeHTTPAccess, field, "regex", pattern, "")
	}
	for field, pattern := range nginxIngressRegexPatterns {
		ensureFieldExtractor(LogTypeNginxIngress, field, "regex", pattern, "")
	}

	if syslogRegexPatterns != nil {
		for field, alias := range syslogRegexGroup {
			pattern := syslogRegexPatterns[field]
			if pattern == "" {
				pattern = patternValueFor("syslog")
			}
			ensureFieldExtractor(LogTypeSyslog, field, "regex", pattern, alias)
		}
	}

	ensureFieldExtractor(LogTypeCEF, "cef.device_vendor", "regex", `CEF:[^|]*\|(?P<device_vendor>[^|]*)\|`, "device_vendor")
	ensureFieldExtractor(LogTypeCEF, "cef.device_product", "regex", `CEF:[^|]*\|[^|]*\|(?P<device_product>[^|]*)\|`, "device_product")
	ensureFieldExtractor(LogTypeCEF, "cef.device_version", "regex", `CEF:[^|]*\|[^|]*\|[^|]*\|(?P<device_version>[^|]*)\|`, "device_version")
	ensureFieldExtractor(LogTypeCEF, "cef.signature_id", "regex", `CEF:[^|]*\|[^|]*\|[^|]*\|[^|]*\|(?P<signature_id>[^|]*)\|`, "signature_id")
	ensureFieldExtractor(LogTypeCEF, "cef.extension.src", "regex", `\bsrc=(?P<src>[^\s]+)`, "src")
	ensureFieldExtractor(LogTypeCEF, "cef.extension.suser", "regex", `\bsuser=(?P<suser>[^\s]+)`, "suser")
	ensureFieldExtractor(LogTypeCEF, "cef.extension.duser", "regex", `\bduser=(?P<duser>[^\s]+)`, "duser")
	ensureFieldExtractor(LogTypeCEF, "cef.extension.msg", "regex", `\bmsg=(?P<msg>.*)`, "msg")
	ensureFieldExtractor(LogTypeCEF, "cef.extension.shost", "regex", `\bshost=(?P<shost>.+?)\s*cs1Label=`, "shost")
	ensureFieldExtractor(LogTypeCEF, "cef.extension.cs1", "regex", `\bcs1=(?P<cs1>[^\s]+)`, "cs1")
	ensureFieldExtractor(LogTypeCEF, "cef.extension.cs1Label", "regex", `\bcs1Label=(?P<cs1Label>[^\s]+)`, "cs1Label")
	ensureFieldExtractor(LogTypeCEF, "cef.extension.cs2", "regex", `\bcs2=(?P<cs2>[^\s]+)`, "cs2")
	ensureFieldExtractor(LogTypeCEF, "cef.extension.cs2Label", "regex", `\bcs2Label=(?P<cs2Label>[^\s]+)`, "cs2Label")

	registerWindowsExtractors()
	registerDNSResolverExtractors()
	registerDNSEventExtractors()
	registerKubernetesExtractors()
	registerCiscoExtractors()
	registerApacheErrorExtractors()
	registerGoAPIExtractors()
	registerCloudTrailExtractors()
}

func registerWindowsExtractors() {
	pattern := windowsSingleLinePattern
	ensureFieldExtractor(LogTypeWindows, "event.provider", "regex", pattern, "sourceName")
	ensureFieldExtractor(LogTypeWindows, "event.code", "regex", pattern, "eventCode")
	ensureFieldExtractor(LogTypeWindows, "event.type", "regex", pattern, "eventType")
	ensureFieldExtractor(LogTypeWindows, "host.name", "regex", pattern, "computerName")
	ensureFieldExtractor(LogTypeWindows, "log.file.name", "regex", pattern, "logName")
	ensureFieldExtractor(LogTypeWindows, "log.record_id", "regex", pattern, "recordNumber")
	ensureFieldExtractor(LogTypeWindows, "winlog.task", "regex", pattern, "taskCategory")
	ensureFieldExtractor(LogTypeWindows, "event.action", "regex", pattern, "taskCategory")
	ensureFieldExtractor(LogTypeWindows, "event.reason", "regex", pattern, "keywords")
	ensureFieldExtractor(LogTypeWindows, "message", "regex", pattern, "message")
}

func registerDNSResolverExtractors() {
	ensureFieldExtractor(LogTypeDNSResolver, "client.address", "regex", `\[[A-Z]+\]\s+(?P<client_address>[0-9A-Fa-f:\.]+)`, "client_address")
	ensureFieldExtractor(LogTypeDNSResolver, "client.port", "regex", `(?P<client_port>\d+)\s+-\s+`, "client_port")
	ensureFieldExtractor(LogTypeDNSResolver, "dns.id", "regex", `-\s+(?P<dns_id>\d+)\s+"`, "dns_id")
	ensureFieldExtractor(LogTypeDNSResolver, "dns.question.type", "regex", `"(?P<dns_question_type>\w+)\s+\w+\s+[^"']+"`, "dns_question_type")
	ensureFieldExtractor(LogTypeDNSResolver, "dns.question.class", "regex", `"\w+\s+(?P<dns_question_class>\w+)\s+[^"']+"`, "dns_question_class")
	ensureFieldExtractor(LogTypeDNSResolver, "dns.question.name", "regex", `"\w+\s+\w+\s+(?P<dns_question_name>[^"']+)"`, "dns_question_name")
	ensureFieldExtractor(LogTypeDNSResolver, "dns.response_code", "regex", `"\s+(?P<dns_response_code>\S+)`, "dns_response_code")
	ensureFieldExtractor(LogTypeDNSResolver, "dns.header_flags", "regex", `\s+(?P<dns_header_flags>(?:qr|rd|ra|ad|,)+)`, "dns_header_flags")
	ensureFieldExtractor(LogTypeDNSResolver, "dns.response.size", "regex", `\s+(?P<dns_response_size>\d+)\s+\d+`, "dns_response_size")
	ensureFieldExtractor(LogTypeDNSResolver, "dns.response.time_sec", "regex", `\s+(?P<dns_response_time_sec>\d+(?:\.\d+)?)$`, "dns_response_time_sec")
}

func registerDNSEventExtractors() {
	ensureDNSEventExtractor("dns.question.name", "QName")
	ensureDNSEventExtractor("dns.question.type", "QType")
	ensureDNSEventExtractor("dns.response_code", "RCode")
	ensureDNSEventExtractor("dns.answers.data", "RData")
	ensureDNSEventExtractor("@timestamp", "EventTime")
	ensureDNSEventExtractor("threat.indicator.confidence", "Confidence")
	ensureDNSEventExtractor("observer.name", "Device")
	ensureDNSEventExtractor("observer.geo.country_name", "Country")
	ensureDNSEventExtractor("network.name", "Network")
	ensureDNSEventExtractor("network.transport", "Protocol")
	ensureDNSEventExtractor("observer.mac", "MacAddress")
	ensureDNSEventExtractor("observer.os.version", "OSVersion")
	ensureDNSEventExtractor("threat.feed.name", "FeedName")
	ensureDNSEventExtractor("rule.name", "PolicyName")
	ensureDNSEventExtractor("user.name", "User")
	ensureDNSEventExtractor("client.address", "QIP")
	ensureDNSEventExtractor("client.port", "QPort")
	ensureDNSEventExtractor("server.address", "RIP")
	ensureDNSEventExtractor("server.port", "RPort")
	ensureDNSEventExtractor("FeedType", "FeedType")
	ensureDNSEventExtractor("TClass", "TClass")
	ensureDNSEventExtractor("TProperty", "TProperty")
	ensureDNSEventExtractor("Pid", "Pid")
}

func ensureDNSEventExtractor(field, rawKey string) {
	if strings.TrimSpace(field) == "" {
		return
	}
	if rawKey == "" {
		rawKey = field
	}
	alias := sanitizeAlias(field)
	if alias == "" {
		alias = "value"
	}
	pattern := fmt.Sprintf(`(?:^|,|\{)\s*"%s"\s*:\s*"(?P<%s>[^"]*)"`, regexp.QuoteMeta(rawKey), alias)
	ensureFieldExtractor(LogTypeDNSEvent, field, "regex", pattern, alias)
}

func registerKubernetesExtractors() {
	pattern := kubernetesPattern
	ensureFieldExtractor(LogTypeKubernetes, "k8s.pod.uid", "regex", pattern, "pod")
	ensureFieldExtractor(LogTypeKubernetes, "log.level", "regex", pattern, "severity")
	ensureFieldExtractor(LogTypeKubernetes, "message", "regex", pattern, "message")
}

func registerCiscoExtractors() {
	ensureFieldExtractor(LogTypeCiscoIOS, "cisco.facility", "regex", `%(?P<cisco_facility>[A-Z0-9_-]+)-\d+-[A-Z0-9_-]+:`, "cisco_facility")
	ensureFieldExtractor(LogTypeCiscoIOS, "event.severity", "regex", `%(?:[A-Z0-9_-]+)-(?P<event_severity>\d+)-[A-Z0-9_-]+:`, "event_severity")
	ensureFieldExtractor(LogTypeCiscoIOS, "cisco.mnemonic", "regex", `%(?:[A-Z0-9_-]+)-\d+-(?P<cisco_mnemonic>[A-Z0-9_-]+):`, "cisco_mnemonic")
	ensureFieldExtractor(LogTypeCiscoIOS, "network.interface.name", "regex", `Interface (?P<network_interface_name>[^,]+)`, "network_interface_name")
	ensureFieldExtractor(LogTypeCiscoIOS, "event.state", "regex", `changed state to (?P<event_state>\w+)`, "event_state")
}

func registerApacheErrorExtractors() {
	pattern := apacheErrorPattern
	ensureFieldExtractor(LogTypeApacheError, "@timestamp", "regex", pattern, "timestamp")
	ensureFieldExtractor(LogTypeApacheError, "log.level", "regex", pattern, "level")
	ensureFieldExtractor(LogTypeApacheError, "client.address", "regex", pattern, "client")
	ensureFieldExtractor(LogTypeApacheError, "message", "regex", pattern, "message")
	ensureFieldExtractor(LogTypeApacheError, "process.pid", "regex", pattern, "pid")
	ensureFieldExtractor(LogTypeApacheError, "process.thread.id", "regex", pattern, "tid")
}

func registerGoAPIExtractors() {
	pattern := goAPIPattern
	ensureFieldExtractor(LogTypeGoAPI, "@timestamp", "regex", pattern, "timestamp")
	ensureFieldExtractor(LogTypeGoAPI, "log.level", "regex", pattern, "level")
	ensureFieldExtractor(LogTypeGoAPI, "code.filepath", "regex", pattern, "source")
	ensureFieldExtractor(LogTypeGoAPI, "code.lineno", "regex", pattern, "line")
	ensureFieldExtractor(LogTypeGoAPI, "message", "regex", pattern, "body")
	ensureFieldExtractor(LogTypeGoAPI, "http.request.method", "regex", `method:(?P<http_request_method>\S+)`, "http_request_method")
	ensureFieldExtractor(LogTypeGoAPI, "http.request.uri", "regex", `uri:(?P<http_request_uri>\S+)`, "http_request_uri")
	ensureFieldExtractor(LogTypeGoAPI, "auth.password", "regex", `password:(?P<auth_password>\S+)`, "auth_password")
	ensureFieldExtractor(LogTypeGoAPI, "service.name", "regex", `request (?P<service_name>\S+)`, "service_name")
	ensureFieldExtractor(LogTypeGoAPI, "processing.latency", "regex", `latency:(?P<processing_latency>\d+(?:ms|s|us|ns))`, "processing_latency")
}

func registerCloudTrailExtractors() {
	attr := func(path string) string {
		return fmt.Sprintf(`attributes["%s"]`, path)
	}
	ensureFieldExtractor(LogTypeCloudTrail, "@timestamp", "json", attr("eventTime"), "")
	ensureFieldExtractor(LogTypeCloudTrail, "event.action", "json", attr("eventName"), "")
	ensureFieldExtractor(LogTypeCloudTrail, "event.category", "json", attr("eventCategory"), "")
	ensureFieldExtractor(LogTypeCloudTrail, "event.type", "json", attr("eventType"), "")
	ensureFieldExtractor(LogTypeCloudTrail, "event.id", "json", attr("eventID"), "")
	ensureFieldExtractor(LogTypeCloudTrail, "event.version", "json", attr("eventVersion"), "")
	ensureFieldExtractor(LogTypeCloudTrail, "event.provider", "json", attr("eventSource"), "")
	ensureFieldExtractor(LogTypeCloudTrail, "event.outcome", "json", attr("responseElements.ConsoleLogin"), "")
	ensureFieldExtractor(LogTypeCloudTrail, "cloud.region", "json", attr("awsRegion"), "")
	ensureFieldExtractor(LogTypeCloudTrail, "cloud.account.id", "json", attr("recipientAccountId"), "")
	ensureFieldExtractor(LogTypeCloudTrail, "source.ip", "json", attr("sourceIPAddress"), "")
	ensureFieldExtractor(LogTypeCloudTrail, "user_agent.original", "json", attr("userAgent"), "")
	ensureFieldExtractor(LogTypeCloudTrail, "service.name", "json", attr("eventSource"), "")
	ensureFieldExtractor(LogTypeCloudTrail, "user.name", "json", attr("userIdentity.userName"), "")
	ensureFieldExtractor(LogTypeCloudTrail, "user.id", "json", attr("userIdentity.principalId"), "")
	ensureFieldExtractor(LogTypeCloudTrail, "user.type", "json", attr("userIdentity.type"), "")
	ensureFieldExtractor(LogTypeCloudTrail, "user.arn", "json", attr("userIdentity.arn"), "")
	ensureFieldExtractor(LogTypeCloudTrail, "auth.mfa.id", "json", attr("additionalEventData.MFAIdentifier"), "")
	ensureFieldExtractor(LogTypeCloudTrail, "auth.mfa.result", "json", attr("additionalEventData.MFAUsed"), "")
	ensureFieldExtractor(LogTypeCloudTrail, "http.request.referrer", "json", attr("additionalEventData.LoginTo"), "")
}

func buildOCSFRecords(records []Record) []OCSFRecord {
	if len(records) == 0 {
		return nil
	}
	ocsfRecords := make([]OCSFRecord, 0, len(records))
	for _, rec := range records {
		ocsfRecord := OCSFRecord{
			Raw:        rec.Raw,
			Timestamp:  rec.Timestamp,
			Severity:   rec.Severity,
			Message:    rec.Body,
			Attributes: make(map[string]string),
		}
		if rec.Attributes != nil {
			for key, value := range rec.Attributes {
				if strings.HasPrefix(key, "ocsf.") {
					trimmed := strings.TrimPrefix(key, "ocsf.")
					ocsfRecord.Attributes[trimmed] = value
					switch trimmed {
					case "event.class_name":
						ocsfRecord.ClassName = value
					case "event.type":
						ocsfRecord.EventType = value
					case "event.category":
						ocsfRecord.Category = value
					case "event.status":
						ocsfRecord.Status = value
					case "severity":
						if ocsfRecord.Severity == "" {
							ocsfRecord.Severity = value
						}
					case "message":
						if value != "" {
							ocsfRecord.Message = value
						}
					case "time":
						if value != "" && ocsfRecord.Timestamp == "" {
							ocsfRecord.Timestamp = value
						}
					}
				}
			}
		}
		if len(ocsfRecord.Attributes) == 0 {
			ocsfRecord.Attributes = nil
		}
		if ocsfRecord.ClassName == "" {
			ocsfRecord.ClassName = string(rec.Type)
		}
		ocsfRecords = append(ocsfRecords, ocsfRecord)
	}
	return ocsfRecords
}

func formatCollectorConfig(detectedTypes []LogType, pipelineName string, statements []string) string {
	receivers := collectorReceiversForTypes(detectedTypes)
	receiverIDs := make([]string, 0, len(receivers))
	lines := []string{
		"receivers:",
	}
	for _, receiver := range receivers {
		receiverIDs = append(receiverIDs, receiver.id)
		lines = append(lines, receiver.lines...)
	}

	transformID := "transform/normalize"
	if pipelineName == "ocsf" {
		transformID = "transform/ocsf"
	}

	lines = append(lines,
		"",
		"processors:",
		"  memory_limiter:",
		"    check_interval: 1s",
		"    limit_mib: 512",
		"  batch: {}",
		fmt.Sprintf("  %s:", transformID),
		"    error_mode: ignore",
		"    log_statements:",
		"      - context: log",
		"        statements:",
	)
	for _, stmt := range sanitizeOTTLStatements(statements) {
		lines = append(lines, fmt.Sprintf("          - %s", yamlSingleQuoted(stmt)))
	}

	lines = append(lines,
		"",
		"exporters:",
		"  debug:",
		"    verbosity: detailed",
		"",
		"service:",
		"  pipelines:",
		"    logs:",
		fmt.Sprintf("      receivers: [%s]", strings.Join(receiverIDs, ", ")),
		fmt.Sprintf("      processors: [memory_limiter, %s, batch]", transformID),
		"      exporters: [debug]",
	)

	return strings.Join(lines, "\n")
}

type collectorReceiver struct {
	id    string
	lines []string
}

func collectorReceiversForTypes(detectedTypes []LogType) []collectorReceiver {
	seen := map[string]struct{}{}
	var receivers []collectorReceiver
	add := func(receiver collectorReceiver) {
		if receiver.id == "" {
			return
		}
		if _, ok := seen[receiver.id]; ok {
			return
		}
		seen[receiver.id] = struct{}{}
		receivers = append(receivers, receiver)
	}

	for _, logType := range detectedTypes {
		switch logType {
		case LogTypeSyslog:
			add(syslogCollectorReceiver())
		default:
			add(filelogCollectorReceiver(logType))
		}
	}

	if len(receivers) == 0 {
		add(otlpCollectorReceiver())
	}

	sort.Slice(receivers, func(i, j int) bool {
		return receivers[i].id < receivers[j].id
	})
	return receivers
}

func filelogCollectorReceiver(logType LogType) collectorReceiver {
	id := fmt.Sprintf("filelog/%s", logType)
	lines := []string{
		fmt.Sprintf("  %s:", id),
		"    include:",
	}
	for _, include := range suggestedFilelogIncludes(logType) {
		lines = append(lines, fmt.Sprintf("      - %s", yamlSingleQuoted(include)))
	}
	lines = append(lines,
		"    start_at: beginning",
		"    include_file_name: false",
		"    include_file_path: true",
	)
	if operators := filelogOperatorsForType(logType); len(operators) > 0 {
		lines = append(lines, "    operators:")
		lines = append(lines, operators...)
	}
	return collectorReceiver{id: id, lines: lines}
}

func syslogCollectorReceiver() collectorReceiver {
	return collectorReceiver{
		id: "syslog",
		lines: []string{
			"  syslog:",
			"    tcp:",
			"      listen_address: 0.0.0.0:54526",
			"    udp:",
			"      listen_address: 0.0.0.0:54526",
			"    protocol: rfc3164",
		},
	}
}

func otlpCollectorReceiver() collectorReceiver {
	return collectorReceiver{
		id: "otlp",
		lines: []string{
			"  otlp:",
			"    protocols:",
			"      grpc: {}",
			"      http: {}",
		},
	}
}

func suggestedFilelogIncludes(logType LogType) []string {
	switch logType {
	case LogTypeHTTPAccess:
		return []string{"/var/log/httpd/access.log", "/var/log/nginx/access.log"}
	case LogTypeNginxIngress:
		return []string{"/var/log/nginx/ingress.log", "/var/log/containers/*ingress*.log"}
	case LogTypeApacheError:
		return []string{"/var/log/httpd/error.log", "/var/log/apache2/error.log"}
	case LogTypeJSON:
		return []string{"/var/log/app/*.json.log"}
	case LogTypeCloudTrail:
		return []string{"/var/log/cloudtrail/*.json"}
	case LogTypeWindows, LogTypeWindowsXML, LogTypeWindowsJSON:
		return []string{"C:/ProgramData/OTelDataMapper/windows/*.log"}
	case LogTypeKubernetes:
		return []string{"/var/log/containers/*.log"}
	case LogTypeJava:
		return []string{"/var/log/app/*.log"}
	case LogTypeKeyValue:
		return []string{"/var/log/app/*.log"}
	case LogTypeSecurity:
		return []string{"/var/log/security/*.log"}
	case LogTypeObjectStore:
		return []string{"/var/log/object-storage/*.log"}
	case LogTypeCMS:
		return []string{"/var/log/content/*.log"}
	case LogTypeBigtable:
		return []string{"/var/log/gcp/bigtable*.log"}
	case LogTypeHTTPClient:
		return []string{"/var/log/app/http-client*.log"}
	case LogTypeDNSResolver:
		return []string{"/var/log/coredns.log", "/var/log/dns/*.log"}
	case LogTypeClickHouse:
		return []string{"/var/log/clickhouse-server/clickhouse-server.log"}
	case LogTypeCEF:
		return []string{"/var/log/security/*.cef"}
	case LogTypeCSVFirewall:
		return []string{"/var/log/firewall/*.csv"}
	case LogTypeFluentBit:
		return []string{"/var/log/fluent-bit/*.log"}
	case LogTypeDNSEvent:
		return []string{"/var/log/dns-events/*.json"}
	case LogTypeCiscoIOS:
		return []string{"/var/log/network/cisco-ios.log"}
	case LogTypeGoAPI:
		return []string{"/var/log/app/go-api.log"}
	case LogTypeLEEF:
		return []string{"/var/log/security/*.leef"}
	default:
		return []string{"/var/log/*.log"}
	}
}

func filelogOperatorsForType(logType LogType) []string {
	switch logType {
	case LogTypeJSON, LogTypeCloudTrail, LogTypeWindowsJSON, LogTypeFluentBit:
		return []string{
			"      - type: json_parser",
			"        id: parse_json_body",
			"        parse_from: body",
			"        parse_to: attributes",
		}
	case LogTypeHTTPAccess, LogTypeNginxIngress:
		return regexParserOperator("parse_http_access", httpAccessPattern)
	case LogTypeApacheError:
		return regexParserOperator("parse_apache_error", apacheErrorPattern)
	case LogTypeKubernetes:
		return regexParserOperator("parse_kubernetes", kubernetesPattern)
	case LogTypeJava:
		return regexParserOperator("parse_java", javaAppPattern)
	case LogTypeDNSResolver:
		return regexParserOperator("parse_dns_resolver", corednsPattern)
	case LogTypeCiscoIOS:
		return regexParserOperator("parse_cisco_ios", ciscoIOSPattern)
	case LogTypeGoAPI:
		return regexParserOperator("parse_go_api", goAPIPattern)
	case LogTypeLEEF:
		return regexParserOperator("parse_leef", leefPattern)
	case LogTypeCEF:
		return regexParserOperator("parse_cef", cefSyslogPattern)
	default:
		return nil
	}
}

func regexParserOperator(id, pattern string) []string {
	return []string{
		"      - type: regex_parser",
		fmt.Sprintf("        id: %s", id),
		"        parse_from: body",
		"        parse_to: attributes",
		fmt.Sprintf("        regex: %s", yamlSingleQuoted(pattern)),
	}
}

func sanitizeOTTLStatements(statements []string) []string {
	var cleaned []string
	for _, stmt := range statements {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" || strings.HasPrefix(stmt, "//") {
			continue
		}
		cleaned = append(cleaned, stmt)
	}
	return uniqueStatements(cleaned)
}

func yamlSingleQuoted(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func firstNonEmptyEnv(keys ...string) string {
	for _, key := range keys {
		if value := strings.TrimSpace(os.Getenv(key)); value != "" {
			return value
		}
	}
	return ""
}

func normalizeRecordAttributes(rec *Record) {
	if rec == nil || len(rec.Attributes) == 0 {
		return
	}
	canonical := canonicalizeAttributes(rec.Attributes)
	rec.Attributes = canonical

	if ts := canonical["@timestamp"]; ts != "" {
		rec.Timestamp = ts
	}
	if rec.Severity == "" {
		if lvl := canonical["log.level"]; lvl != "" {
			rec.Severity = strings.ToUpper(lvl)
		}
	}
	if rec.Body == "" {
		if msg := canonical["message"]; msg != "" {
			rec.Body = msg
		}
	}
	enrichOCSFAttributes(rec)
	enrichDNSEventAttributes(rec)
}

func canonicalizeAttributes(attrs map[string]string) map[string]string {
	canonical := make(map[string]string, len(attrs))
	for rawKey, rawVal := range attrs {
		if strings.TrimSpace(rawKey) == "" {
			continue
		}
		key := canonicalFieldName(rawKey)
		if key == "" {
			continue
		}
		trimmed := strings.TrimSpace(rawVal)
		if trimmed == "" {
			continue
		}
		if existing, ok := canonical[key]; ok && existing != "" {
			continue
		}
		canonical[key] = trimmed
	}
	return canonical
}

func enrichDNSEventAttributes(rec *Record) {
	if rec == nil || rec.Type != LogTypeDNSEvent || rec.Attributes == nil {
		return
	}
	if strings.TrimSpace(rec.Attributes["client.address"]) == "" {
		if fallback := strings.TrimSpace(rec.Attributes["observer.name"]); fallback != "" {
			rec.Attributes["client.address"] = fallback
		}
	}
}

func canonicalFieldName(raw string) string {
	key := strings.TrimSpace(raw)
	if key == "" {
		return ""
	}
	sanitized := sanitizeKeyForLookup(key)
	if sanitized == "" {
		if _, ok := ecsFieldSet[key]; ok {
			return key
		}
		return key
	}
	if alias, ok := attributeKeyAliases[sanitized]; ok {
		if alias == "" {
			return ""
		}
		if _, ok := ecsFieldSet[alias]; ok {
			return alias
		}
		if canonical, ok := ecsFieldLookup[sanitizeKeyForLookup(alias)]; ok {
			return canonical
		}
		return alias
	}
	if canonical, ok := ecsFieldLookup[sanitized]; ok {
		return canonical
	}
	if _, ok := ecsFieldSet[key]; ok {
		return key
	}
	return key
}

func sanitizeKeyForLookup(key string) string {
	key = strings.TrimSpace(strings.ToLower(key))
	if key == "" {
		return ""
	}
	return keySanitizer.Replace(key)
}

func secondsToNanoseconds(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return ""
	}
	val, err := strconv.ParseFloat(trimmed, 64)
	if err != nil {
		return ""
	}
	nanos := int64(math.Round(val * 1e9))
	return strconv.FormatInt(nanos, 10)
}

func mapCiscoSeverity(code string) string {
	switch strings.TrimSpace(code) {
	case "0":
		return "EMERGENCY"
	case "1":
		return "ALERT"
	case "2":
		return "CRITICAL"
	case "3":
		return "ERROR"
	case "4":
		return "WARNING"
	case "5":
		return "NOTICE"
	case "6":
		return "INFO"
	case "7":
		return "DEBUG"
	default:
		return strings.ToUpper(strings.TrimSpace(code))
	}
}

func mapSyslogRFCSeverity(pri int) string {
	severity := pri % 8
	switch severity {
	case 0:
		return "EMERGENCY"
	case 1:
		return "ALERT"
	case 2:
		return "CRITICAL"
	case 3:
		return "ERROR"
	case 4:
		return "WARNING"
	case 5:
		return "NOTICE"
	case 6:
		return "INFO"
	case 7:
		return "DEBUG"
	default:
		return ""
	}
}

func stripSyslogPriority(line string) (string, string) {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "<") {
		if idx := strings.Index(trimmed, ">"); idx > 1 {
			pri := strings.TrimSpace(trimmed[1:idx])
			rest := strings.TrimSpace(trimmed[idx+1:])
			return rest, pri
		}
	}
	return line, ""
}

func applySyslogPriority(attrs map[string]string, pri string) {
	if attrs == nil || strings.TrimSpace(pri) == "" {
		return
	}
	attrs["log.syslog.priority"] = pri
	if attrs["log.level"] == "" {
		if val, err := strconv.Atoi(pri); err == nil {
			attrs["log.level"] = mapSyslogRFCSeverity(val)
		}
	}
}

func extractCiscoInterfaceState(message string) (string, string) {
	if message == "" || ciscoInterfaceRegex == nil {
		return "", ""
	}
	match := ciscoInterfaceRegex.FindStringSubmatch(message)
	if match == nil {
		return "", ""
	}
	groups := matchToMap(ciscoInterfaceRegex, match)
	iface := strings.TrimSpace(groups["interface"])
	state := strings.TrimSpace(groups["state"])
	return iface, state
}

func mapCiscoOutcome(state string) string {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "up":
		return "success"
	case "down":
		return "failure"
	default:
		return ""
	}
}

func uniqueStatements(input []string) []string {
	seen := make(map[string]struct{}, len(input))
	result := make([]string, 0, len(input))
	for _, stmt := range input {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		if _, ok := seen[stmt]; ok {
			continue
		}
		seen[stmt] = struct{}{}
		result = append(result, stmt)
	}
	return result
}

func escapeRegexPattern(pattern string) string {
	pattern = strings.ReplaceAll(pattern, `\`, `\\`)
	pattern = strings.ReplaceAll(pattern, `"`, `\"`)
	return pattern
}

func unescapeDetectorPattern(pattern string) string {
	if pattern == "" {
		return pattern
	}
	return strings.ReplaceAll(pattern, `\\`, `\`)
}

func fieldExtractorFor(logType LogType, field string) (fieldExtractorSpec, bool) {
	if specMap, ok := fieldExtractorRegistry[logType]; ok {
		if spec, ok := specMap[field]; ok {
			if spec.alias == "" {
				spec.alias = sanitizeAlias(field)
				specMap[field] = spec
			}
			return spec, true
		}
	}
	return fieldExtractorSpec{}, false
}

func ottlStringLiteral(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	value = strings.ReplaceAll(value, "\n", `\n`)
	return `"` + value + `"`
}

func patternForLogType(logType LogType) string {
	if patterns := logTypePatternCatalog[logType]; len(patterns) > 0 {
		for _, pattern := range patterns {
			if trimmed := strings.TrimSpace(pattern); trimmed != "" {
				return trimmed
			}
		}
	}
	for _, spec := range detectorSpecs {
		if spec == nil || spec.Type != logType {
			continue
		}
		if trimmed := strings.TrimSpace(spec.Pattern); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func containsType(list []LogType, target LogType) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func trackFieldOrigins(dest map[string]map[LogType]struct{}, attrs map[string]string, logType LogType) {
	if attrs == nil {
		return
	}
	for key := range attrs {
		if key == "" {
			continue
		}
		if _, ok := dest[key]; !ok {
			dest[key] = map[LogType]struct{}{}
		}
		dest[key][logType] = struct{}{}
	}
}

func summarizeFieldOrigins(origins map[string]map[LogType]struct{}) map[string][]LogType {
	if origins == nil {
		return nil
	}
	result := make(map[string][]LogType, len(origins))
	for field, typeSet := range origins {
		var list []LogType
		for t := range typeSet {
			list = append(list, t)
		}
		sort.Slice(list, func(i, j int) bool { return list[i] < list[j] })
		result[field] = list
	}
	return result
}

func formatLabels(attrs map[string]string) string {
	if len(attrs) == 0 {
		return ""
	}
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([]string, 0, len(keys))
	for _, k := range keys {
		pairs = append(pairs, fmt.Sprintf("%s=%s", k, attrs[k]))
	}
	return strings.Join(pairs, ", ")
}

func buildTypeRationales(records []Record) map[LogType]string {
	if len(records) == 0 {
		return nil
	}
	counts := make(map[LogType]int)
	for _, rec := range records {
		if rec.Type == "" {
			continue
		}
		counts[rec.Type]++
	}
	if len(counts) == 0 {
		return nil
	}
	result := make(map[LogType]string, len(counts))
	for logType, count := range counts {
		label := "record"
		if count != 1 {
			label = "records"
		}
		result[logType] = fmt.Sprintf("%d %s matched the detector", count, label)
	}
	return result
}

func buildTypePatterns(detected map[LogType]struct{}) map[LogType][]string {
	if len(detected) == 0 {
		return nil
	}
	result := make(map[LogType][]string)
	for logType := range detected {
		patterns, ok := logTypePatternCatalog[logType]
		if !ok || len(patterns) == 0 {
			continue
		}
		result[logType] = append([]string(nil), patterns...)
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

func parseBigtableConfigFields(payload string) map[string]string {
	result := make(map[string]string)
	if payload == "" {
		return result
	}
	var (
		depth int
		start int
	)
	addSegment := func(segment string) {
		segment = strings.TrimSpace(segment)
		if segment == "" {
			return
		}
		kv := strings.SplitN(segment, "=", 2)
		if len(kv) != 2 {
			return
		}
		key := strings.TrimSpace(kv[0])
		value := strings.TrimSpace(kv[1])
		if key == "" {
			return
		}
		result[key] = value
	}

	for i, r := range payload {
		switch r {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				addSegment(payload[start:i])
				start = i + 1
			}
		}
	}
	if start < len(payload) {
		addSegment(payload[start:])
	}
	return result
}
func applyLEEFAliases(attrs map[string]string) {
	if attrs == nil {
		return
	}
	copyIf := func(src, dest string) {
		val := strings.TrimSpace(attrs[src])
		if val == "" {
			return
		}
		if _, exists := attrs[dest]; !exists || attrs[dest] == "" {
			attrs[dest] = val
		}
	}
	copyIf("src", "client.address")
	copyIf("dst", "server.address")
	copyIf("srcPreNAT", "client.address")
	copyIf("dstPreNAT", "server.address")
	copyIf("srcPort", "client.port")
	copyIf("dstPort", "server.port")
	copyIf("srcPreNATPort", "client.port")
	copyIf("dstPreNATPort", "server.port")
	copyIf("srcPostNAT", "client.nat.ip")
	copyIf("dstPostNAT", "server.nat.ip")
	copyIf("srcPostNATPort", "client.nat.port")
	copyIf("dstPostNATPort", "server.nat.port")
	copyIf("srcBytes", "client.bytes")
	copyIf("dstBytes", "server.bytes")
	copyIf("srcPackets", "client.packets")
	copyIf("dstPackets", "server.packets")
	copyIf("usrName", "user.name")
	copyIf("domain", "user.domain")
	copyIf("srcMAC", "client.mac")
	copyIf("dstMAC", "server.mac")
	copyIf("srcIP", "client.address")
	copyIf("dstIP", "server.address")
	copyIf("proto", "network.transport")
	copyIf("direction", "network.direction")

	if cat := strings.TrimSpace(attrs["cat"]); cat != "" && attrs["event.category"] == "" {
		attrs["event.category"] = cat
	}
	if sev := strings.TrimSpace(attrs["sev"]); sev != "" {
		attrs["event.severity"] = sev
		if attrs["log.level"] == "" {
			attrs["log.level"] = mapLEEFSeverity(sev)
		}
	}
}

func mapLEEFSeverity(sev string) string {
	if sev == "" {
		return ""
	}
	if val, err := strconv.Atoi(sev); err == nil {
		switch {
		case val >= 8:
			return "CRITICAL"
		case val >= 5:
			return "ERROR"
		case val >= 3:
			return "WARN"
		default:
			return "INFO"
		}
	}
	return strings.ToUpper(sev)
}
