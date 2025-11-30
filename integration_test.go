package main

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestIntegrationExampleCom(t *testing.T) {
	if os.Getenv("NETWORK_TESTS") != "1" {
		t.Skip("Skipping network test. Set NETWORK_TESTS=1 to run")
	}

	cfg := Config{
		Timeout:     10,
		Concurrency: 5,
		CacheDir:    "/tmp/domain-analyzer-test",
		Verbose:     true,
	}

	cache, err := NewCache(cfg.CacheDir, 24*time.Hour)
	if err != nil {
		t.Fatalf("Failed to create cache: %v", err)
	}

	analyzer := NewAnalyzer(cfg, cache)
	ctx := context.Background()

	result := analyzer.AnalyzeDomain(ctx, "example.com")

	if result.Domain != "example.com" {
		t.Errorf("Expected domain example.com, got %s", result.Domain)
	}

	if len(result.DNS.A) == 0 {
		t.Error("Expected at least one A record")
	}

	if len(result.DNS.NS) == 0 {
		t.Error("Expected at least one NS record")
	}

	if result.WHOIS.Registrar == "" {
		t.Error("Expected registrar information")
	}

	if result.WHOIS.CreationDate.IsZero() {
		t.Error("Expected creation date")
	}

	if len(result.IPs) == 0 {
		t.Error("Expected at least one IP info")
	}

	if result.RiskScore < 0 || result.RiskScore > 100 {
		t.Errorf("Risk score out of range: %d", result.RiskScore)
	}

	if result.Confidence == "" {
		t.Error("Expected confidence rating")
	}

	if len(result.RiskReasons) == 0 {
		t.Error("Expected at least one risk reason")
	}

	if len(result.Graph.Nodes) == 0 {
		t.Error("Expected graph nodes")
	}

	if len(result.Graph.Edges) == 0 {
		t.Error("Expected graph edges")
	}

	t.Logf("Domain: %s", result.Domain)
	t.Logf("Risk Score: %d/100 (confidence: %s)", result.RiskScore, result.Confidence)
	t.Logf("A Records: %v", result.DNS.A)
	t.Logf("NS Records: %v", result.DNS.NS)
	t.Logf("Registrar: %s", result.WHOIS.Registrar)
	t.Logf("Creation Date: %s", result.WHOIS.CreationDate)
	t.Logf("Risk Reasons: %v", result.RiskReasons)
}

func TestIntegrationMultipleDomains(t *testing.T) {
	if os.Getenv("NETWORK_TESTS") != "1" {
		t.Skip("Skipping network test. Set NETWORK_TESTS=1 to run")
	}

	cfg := Config{
		Timeout:     10,
		Concurrency: 5,
		CacheDir:    "/tmp/domain-analyzer-test",
		Verbose:     false,
	}

	cache, err := NewCache(cfg.CacheDir, 24*time.Hour)
	if err != nil {
		t.Fatalf("Failed to create cache: %v", err)
	}

	analyzer := NewAnalyzer(cfg, cache)
	ctx := context.Background()

	domains := []string{"example.com", "example.org"}
	results := analyzer.AnalyzeDomains(ctx, domains)

	if len(results) != len(domains) {
		t.Errorf("Expected %d results, got %d", len(domains), len(results))
	}

	for i, result := range results {
		if result.Domain != domains[i] {
			t.Errorf("Expected domain %s, got %s", domains[i], result.Domain)
		}
		if len(result.DNS.A) == 0 {
			t.Errorf("No A records for %s", result.Domain)
		}
	}
}
