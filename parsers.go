package main

import (
	"crypto/x509"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func parseWHOIS(raw string) WHOISInfo {
	info := WHOISInfo{}

	lines := strings.Split(raw, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		lower := strings.ToLower(line)

		if strings.Contains(lower, "registrar:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				info.Registrar = strings.TrimSpace(parts[1])
			}
		}

		if strings.Contains(lower, "creation date") || strings.Contains(lower, "created:") || strings.Contains(lower, "registered:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				dateStr := strings.TrimSpace(parts[1])
				if t, err := parseDate(dateStr); err == nil {
					info.CreationDate = t
				}
			}
		}

		if strings.Contains(lower, "expir") || strings.Contains(lower, "registry expiry date") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				dateStr := strings.TrimSpace(parts[1])
				if t, err := parseDate(dateStr); err == nil {
					info.ExpiryDate = t
				}
			}
		}

		if strings.Contains(lower, "country:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				info.Country = strings.TrimSpace(parts[1])
			}
		}

		if strings.Contains(lower, "organization:") || strings.Contains(lower, "org:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 && !strings.Contains(lower, "org-") {
				info.Org = strings.TrimSpace(parts[1])
			}
		}

		if strings.Contains(lower, "redacted") || strings.Contains(lower, "data protected") ||
			strings.Contains(lower, "privacy") || strings.Contains(lower, "private") {
			info.Private = true
		}
	}

	return info
}

func parseASN(raw string) ASNInfo {
	info := ASNInfo{}

	lines := strings.Split(raw, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		lower := strings.ToLower(line)

		if strings.Contains(lower, "originas:") || strings.Contains(lower, "origin:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				asnStr := strings.TrimSpace(parts[1])
				asnStr = strings.TrimPrefix(asnStr, "AS")
				if asn, err := strconv.Atoi(asnStr); err == nil {
					info.ASN = asn
				}
			}
		}

		if strings.Contains(lower, "asname:") || strings.Contains(lower, "as-name:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				info.Name = strings.TrimSpace(parts[1])
			}
		}

		if strings.Contains(lower, "orgname:") || strings.Contains(lower, "org-name:") {
			if info.Name == "" {
				parts := strings.SplitN(line, ":", 2)
				if len(parts) == 2 {
					info.Name = strings.TrimSpace(parts[1])
				}
			}
		}

		if strings.Contains(lower, "netname:") {
			if info.Name == "" {
				parts := strings.SplitN(line, ":", 2)
				if len(parts) == 2 {
					info.Name = strings.TrimSpace(parts[1])
				}
			}
		}
	}

	re := regexp.MustCompile(`AS(\d+)`)
	if info.ASN == 0 {
		matches := re.FindStringSubmatch(raw)
		if len(matches) > 1 {
			if asn, err := strconv.Atoi(matches[1]); err == nil {
				info.ASN = asn
			}
		}
	}

	return info
}

func parseDate(dateStr string) (time.Time, error) {
	dateStr = strings.TrimSpace(dateStr)

	formats := []string{
		time.RFC3339,
		"2006-01-02T15:04:05Z",
		"2006-01-02 15:04:05",
		"2006-01-02",
		"02-Jan-2006",
		"2006.01.02",
		"20060102",
	}

	for _, format := range formats {
		if t, err := time.Parse(format, dateStr); err == nil {
			return t, nil
		}
	}

	return time.Time{}, nil
}

func extractSANs(cert *x509.Certificate) []string {
	if cert == nil {
		return nil
	}

	sans := make(map[string]bool)

	if cert.Subject.CommonName != "" {
		sans[cert.Subject.CommonName] = true
	}

	for _, name := range cert.DNSNames {
		sans[name] = true
	}

	var result []string
	for san := range sans {
		if san != "" && !strings.HasPrefix(san, "*") {
			result = append(result, san)
		}
	}

	return result
}
