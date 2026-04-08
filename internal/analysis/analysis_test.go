package analysis

import (
	"os"
	"strings"
	"testing"
)

func loadFixture(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	return data
}

func TestAnalyzeDetectsFamilies(t *testing.T) {
	cases := []struct {
		name      string
		fixture   string
		wantTypes []LogType
	}{
		{"http", "testdata/http.log", []LogType{LogTypeHTTPAccess}},
		{"syslog", "testdata/syslog.log", []LogType{LogTypeSyslog}},
		{"json", "testdata/json.log", []LogType{LogTypeJSON}},
		{"bare_json", "testdata/bare_json.log", []LogType{LogTypeJSON}},
		{"windows_multi", "testdata/windows_multiline.log", []LogType{LogTypeWindows}},
		{"windows_single", "testdata/windows_single.log", []LogType{LogTypeWindows}},
		{"windows_export", "testdata/windows_export.log", []LogType{LogTypeWindows}},
		{"windows_xml", "testdata/windows_xml.log", []LogType{LogTypeWindowsXML}},
		{"windows_headered", "testdata/windows_headered.log", []LogType{LogTypeWindows}},
		{"dns", "testdata/dns.log", []LogType{LogTypeDNSResolver}},
		{"dns_fail", "testdata/dns_fail.log", []LogType{LogTypeDNSResolver}},
		{"cef", "testdata/cef.log", []LogType{LogTypeCEF}},
		{"csv_firewall", "testdata/csv_firewall.log", []LogType{LogTypeCSVFirewall}},
		{"clickhouse", "testdata/clickhouse.log", []LogType{LogTypeClickHouse}},
		{"bigtable", "testdata/bigtable.log", []LogType{LogTypeBigtable}},
		{"kubernetes", "testdata/kubernetes.log", []LogType{LogTypeKubernetes}},
		{"java", "testdata/java.log", []LogType{LogTypeJava}},
		{"fluentbit", "testdata/fluentbit.log", []LogType{LogTypeFluentBit}},
		{"apache_error", "testdata/apache_error.log", []LogType{LogTypeApacheError}},
		{"syslog_rfc5424", "testdata/syslog_rfc5424.log", []LogType{LogTypeSyslog}},
		{"syslog_priority", "testdata/syslog_priority.log", []LogType{LogTypeSyslog}},
		{"leef", "testdata/leef.log", []LogType{LogTypeLEEF}},
		{"leef_syslog", "testdata/leef_syslog.log", []LogType{LogTypeLEEF}},
		{"leef_host", "testdata/leef_host.log", []LogType{LogTypeLEEF}},
		{"go_api", "testdata/go_api.log", []LogType{LogTypeGoAPI}},
		{"cloudtrail", "testdata/cloudtrail.log", []LogType{LogTypeCloudTrail}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := loadFixture(t, tc.fixture)
			res, err := Analyze(tc.name, payload)
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}
			for _, want := range tc.wantTypes {
				if !containsType(res.DetectedTypes, want) {
					t.Fatalf("missing detected type %s (got %v)", want, res.DetectedTypes)
				}
			}
		})
	}
}

func TestParseWindowsXMLEvent(t *testing.T) {
	data, err := os.ReadFile("testdata/windows_xml.log")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	lines := strings.Split(string(data), "\n")
	rec, consumed := parseWindowsXMLEvent(lines)
	if rec == nil {
		t.Fatalf("parseWindowsXMLEvent returned nil, consumed=%d", consumed)
	}
	if rec.Type != LogTypeWindowsXML {
		t.Fatalf("got type %v", rec.Type)
	}
}

func TestAnalyzeBuildsCollectorConfigForSyslog(t *testing.T) {
	payload := loadFixture(t, "testdata/syslog.log")
	res, err := Analyze("syslog", payload)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if res.Pipeline == nil {
		t.Fatalf("expected pipeline config")
	}
	config := res.Pipeline.Config
	checks := []string{
		"receivers:",
		"  syslog:",
		"processors:",
		"  transform/normalize:",
		"log_statements:",
		"service:",
		"      receivers: [syslog]",
	}
	for _, want := range checks {
		if !strings.Contains(config, want) {
			t.Fatalf("collector config missing %q\n%s", want, config)
		}
	}
}

func TestAnalyzeBuildsFilelogOperatorsForStructuredLogs(t *testing.T) {
	payload := loadFixture(t, "testdata/cloudtrail.log")
	res, err := Analyze("cloudtrail", payload)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if res.Pipeline == nil {
		t.Fatalf("expected pipeline config")
	}
	config := res.Pipeline.Config
	checks := []string{
		"filelog/aws_cloudtrail_event",
		"operators:",
		"type: json_parser",
		"parse_from: body",
		"parse_to: attributes",
	}
	for _, want := range checks {
		if !strings.Contains(config, want) {
			t.Fatalf("collector config missing %q\n%s", want, config)
		}
	}
}
