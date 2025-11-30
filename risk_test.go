package main

import (
	"testing"
	"time"
)

func TestCalculateRiskNewDomain(t *testing.T) {
	cfg := Config{Concurrency: 1}
	cache, _ := NewCache("/tmp/test-cache", time.Hour)
	analyzer := NewAnalyzer(cfg, cache)

	result := &DomainResult{
		Domain: "example.xyz",
		WHOIS: WHOISInfo{
			CreationDate: time.Now().Add(-30 * 24 * time.Hour),
			ExpiryDate:   time.Now().Add(60 * 24 * time.Hour),
			Private:      true,
		},
		DNS: DNSRecords{
			A:  []string{"1.2.3.4"},
			NS: []string{"ns1.example.com"},
		},
	}

	score, reasons, confidence := analyzer.calculateRisk(result)

	if score < 30 {
		t.Errorf("Expected high risk score for new .xyz domain, got %d", score)
	}

	foundNewDomain := false
	foundCheapTLD := false
	for _, reason := range reasons {
		if len(reason) > 0 {
			if reason[0] == 'D' {
				foundNewDomain = true
			}
			if reason[0] == 'C' {
				foundCheapTLD = true
			}
		}
	}

	if !foundNewDomain {
		t.Error("Expected risk reason about domain age")
	}

	if !foundCheapTLD {
		t.Error("Expected risk reason about cheap TLD")
	}

	if confidence == "" {
		t.Error("Expected non-empty confidence")
	}
}

func TestCalculateRiskOldDomain(t *testing.T) {
	cfg := Config{Concurrency: 1}
	cache, _ := NewCache("/tmp/test-cache", time.Hour)
	analyzer := NewAnalyzer(cfg, cache)

	result := &DomainResult{
		Domain: "example.com",
		WHOIS: WHOISInfo{
			CreationDate: time.Now().Add(-3650 * 24 * time.Hour),
			ExpiryDate:   time.Now().Add(365 * 24 * time.Hour),
			Private:      false,
		},
		DNS: DNSRecords{
			A:   []string{"1.2.3.4", "5.6.7.8"},
			NS:  []string{"ns1.example.com", "ns2.example.com"},
			MX:  []string{"mail.example.com"},
			TXT: []string{"v=spf1 include:example.com ~all"},
		},
		IPs: []IPInfo{
			{
				IP: "1.2.3.4",
				ASN: ASNInfo{
					ASN:  15169,
					Name: "Google LLC",
				},
			},
		},
	}

	score, reasons, _ := analyzer.calculateRisk(result)

	if score > 20 {
		t.Errorf("Expected low risk score for old .com domain, got %d", score)
	}

	foundSafe := false
	for _, reason := range reasons {
		if len(reason) > 10 && reason[len(reason)-6:] == "(safe)" {
			foundSafe = true
		}
	}

	if !foundSafe {
		t.Error("Expected at least one safe indicator")
	}
}

func TestCalculateRiskSharedHosting(t *testing.T) {
	cfg := Config{Concurrency: 1}
	cache, _ := NewCache("/tmp/test-cache", time.Hour)
	analyzer := NewAnalyzer(cfg, cache)

	sans := make([]string, 15)
	for i := 0; i < 15; i++ {
		sans[i] = "domain" + string(rune('a'+i)) + ".com"
	}

	result := &DomainResult{
		Domain: "example.com",
		WHOIS: WHOISInfo{
			CreationDate: time.Now().Add(-365 * 24 * time.Hour),
		},
		DNS: DNSRecords{
			A: []string{"1.2.3.4"},
		},
		IPs: []IPInfo{
			{
				IP:          "1.2.3.4",
				TLSCertSANs: sans,
			},
		},
	}

	score, reasons, _ := analyzer.calculateRisk(result)

	if score < 5 {
		t.Errorf("Expected some risk for shared hosting, got %d", score)
	}

	foundShared := false
	for _, reason := range reasons {
		if len(reason) > 6 && reason[:6] == "Shared" {
			foundShared = true
		}
	}

	if !foundShared {
		t.Error("Expected risk reason about shared hosting")
	}
}
