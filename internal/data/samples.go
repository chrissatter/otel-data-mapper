package data

import (
	"embed"
	"fmt"
	"strings"
)

// Sample describes an embedded log dataset that can be analyzed.
type Sample struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Filename    string   `json:"filename"`
	Tags        []string `json:"tags"`
}

//go:embed "testdata/*.log"
var sampleFiles embed.FS

var sampleCatalog = []Sample{
	{
		ID:          "web-mixed",
		Name:        "Retail Web Stack Logs",
		Description: "NGINX access logs, Syslog infrastructure events, and JSON app logs from a fictional retail platform.",
		Filename:    "testdata/gemini-samples.log",
		Tags:        []string{"nginx", "syslog", "json", "mixed"},
	},
	{
		ID:          "industry-mixed",
		Name:        "Industry Reference Logs",
		Description: "Mixed operational logs aggregated across multiple devices and services.",
		Filename:    "testdata/industry-sample-logs.log",
		Tags:        []string{"syslog", "network", "setups"},
	},
}

var sampleIndex = func() map[string]Sample {
	m := make(map[string]Sample, len(sampleCatalog))
	for _, s := range sampleCatalog {
		m[s.ID] = s
	}
	return m
}()

// List returns all available log samples.
func List() []Sample {
	out := make([]Sample, len(sampleCatalog))
	copy(out, sampleCatalog)
	return out
}

// Load retrieves the raw bytes for a given sample identifier.
func Load(id string) ([]byte, Sample, error) {
	meta, ok := sampleIndex[id]
	if !ok {
		return nil, Sample{}, fmt.Errorf("unknown sample id %q", id)
	}
	data, err := sampleFiles.ReadFile(meta.Filename)
	if err != nil {
		return nil, Sample{}, fmt.Errorf("read sample %q: %w", id, err)
	}
	return data, meta, nil
}

// Search performs a simple substring lookup across sample metadata.
func Search(query string) []Sample {
	query = strings.ToLower(query)
	var out []Sample
	for _, sample := range sampleCatalog {
		if strings.Contains(strings.ToLower(sample.Name), query) || strings.Contains(strings.ToLower(sample.Description), query) {
			out = append(out, sample)
			continue
		}
		for _, tag := range sample.Tags {
			if strings.Contains(strings.ToLower(tag), query) {
				out = append(out, sample)
				break
			}
		}
	}
	return out
}
