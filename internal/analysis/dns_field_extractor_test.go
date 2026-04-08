package analysis

import "testing"

func TestDNSFieldExtractorsRegistered(t *testing.T) {
    fields := []string{
        "client.address",
        "client.port",
        "server.address",
        "server.port",
        "network.transport",
    }
    for _, field := range fields {
        if _, ok := fieldExtractorFor(LogTypeDNSEvent, field); !ok {
            t.Fatalf("missing extractor for %s", field)
        }
    }
}
