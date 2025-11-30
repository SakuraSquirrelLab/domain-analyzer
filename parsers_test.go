package main

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
)

func TestParseWHOIS(t *testing.T) {
	raw := `Domain Name: EXAMPLE.COM
   Registry Domain ID: 2336799_DOMAIN_COM-VRSN
   Registrar WHOIS Server: whois.iana.org
   Registrar URL: http://res-dom.iana.org
   Updated Date: 2023-08-14T07:01:35Z
   Creation Date: 1995-08-14T04:00:00Z
   Registry Expiry Date: 2024-08-13T04:00:00Z
   Registrar: RESERVED-Internet Assigned Numbers Authority
   Registrar IANA ID: 376
   Registrar Abuse Contact Email: abuse@iana.org
   Registrar Abuse Contact Phone: +1.3108239358
   Domain Status: clientDeleteProhibited
   Domain Status: clientTransferProhibited
   Domain Status: clientUpdateProhibited
   Name Server: A.IANA-SERVERS.NET
   Name Server: B.IANA-SERVERS.NET`

	info := parseWHOIS(raw)

	if info.Registrar != "RESERVED-Internet Assigned Numbers Authority" {
		t.Errorf("Expected registrar RESERVED-Internet Assigned Numbers Authority, got %s", info.Registrar)
	}

	if info.CreationDate.Year() != 1995 {
		t.Errorf("Expected creation year 1995, got %d", info.CreationDate.Year())
	}

	if info.ExpiryDate.Year() != 2024 {
		t.Errorf("Expected expiry year 2024, got %d", info.ExpiryDate.Year())
	}
}

func TestParseWHOISPrivate(t *testing.T) {
	raw := `Domain Name: EXAMPLE.COM
   Registrant Name: REDACTED FOR PRIVACY
   Registrant Organization: Data Protected
   Registrant Email: Please contact the domain owner via privacy@example.com`

	info := parseWHOIS(raw)

	if !info.Private {
		t.Error("Expected private flag to be true")
	}
}

func TestParseASN(t *testing.T) {
	raw := `OriginAS:       AS15169
ASName:         GOOGLE
OrgName:        Google LLC
NetName:        GOOGLE`

	info := parseASN(raw)

	if info.ASN != 15169 {
		t.Errorf("Expected ASN 15169, got %d", info.ASN)
	}

	if info.Name != "GOOGLE" {
		t.Errorf("Expected name GOOGLE, got %s", info.Name)
	}
}

func TestExtractSANs(t *testing.T) {
	cert := &x509.Certificate{
		Subject: pkix.Name{
			CommonName: "example.com",
		},
		DNSNames: []string{"example.com", "www.example.com", "mail.example.com"},
	}

	sans := extractSANs(cert)

	if len(sans) != 3 {
		t.Errorf("Expected 3 SANs, got %d", len(sans))
	}

	found := make(map[string]bool)
	for _, san := range sans {
		found[san] = true
	}

	expected := []string{"example.com", "www.example.com", "mail.example.com"}
	for _, exp := range expected {
		if !found[exp] {
			t.Errorf("Expected to find %s in SANs", exp)
		}
	}
}

func TestParseDate(t *testing.T) {
	tests := []struct {
		input    string
		expected int
	}{
		{"2023-08-14T07:01:35Z", 2023},
		{"2023-08-14 07:01:35", 2023},
		{"2023-08-14", 2023},
		{"14-Aug-2023", 2023},
		{"2023.08.14", 2023},
		{"20230814", 2023},
	}

	for _, test := range tests {
		result, err := parseDate(test.input)
		if err != nil {
			t.Errorf("Failed to parse %s: %v", test.input, err)
			continue
		}
		if result.Year() != test.expected {
			t.Errorf("For input %s, expected year %d, got %d", test.input, test.expected, result.Year())
		}
	}
}

func TestParseDateInvalid(t *testing.T) {
	result, _ := parseDate("invalid-date")
	if !result.IsZero() {
		t.Error("Expected zero time for invalid date")
	}
}