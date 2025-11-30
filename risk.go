package main

import (
	"strings"
	"time"
)

var cheapTLDs = map[string]bool{
	".top": true, ".xyz": true, ".vip": true, ".club": true,
	".trade": true, ".win": true, ".bid": true, ".online": true,
	".site": true, ".website": true, ".space": true, ".tech": true,
}

var knownHostingProviders = map[string]bool{
	"amazon": true, "aws": true, "digitalocean": true, "hetzner": true,
	"ovh": true, "linode": true, "vultr": true, "google cloud": true,
	"microsoft": true, "azure": true, "cloudflare": true,
}

func (a *Analyzer) calculateRisk(result *DomainResult) (int, []string, string) {
	score := 0
	reasons := []string{}
	evidenceCount := 0

	if !result.WHOIS.CreationDate.IsZero() {
		evidenceCount++
		age := time.Since(result.WHOIS.CreationDate)
		if age < 90*24*time.Hour {
			score += 20
			reasons = append(reasons, "Domain age < 90 days (high risk)")
		} else if age < 365*24*time.Hour {
			score += 5
			reasons = append(reasons, "Domain age < 1 year (moderate risk)")
		} else {
			reasons = append(reasons, "Domain age > 1 year (safe)")
		}
	}

	if !result.WHOIS.ExpiryDate.IsZero() {
		evidenceCount++
		daysToExpiry := time.Until(result.WHOIS.ExpiryDate).Hours() / 24
		if daysToExpiry < 90 && daysToExpiry > 0 {
			score += 10
			reasons = append(reasons, "Expiry within 90 days (moderate risk)")
		}
	}

	for tld := range cheapTLDs {
		if strings.HasSuffix(result.Domain, tld) {
			score += 10
			reasons = append(reasons, "Cheap/disposable TLD (moderate risk)")
			evidenceCount++
			break
		}
	}

	recordCount := len(result.DNS.A) + len(result.DNS.AAAA) + len(result.DNS.NS) +
		len(result.DNS.MX) + len(result.DNS.TXT)
	evidenceCount++
	if recordCount <= 3 {
		score += 5
		reasons = append(reasons, "Minimal DNS records (low risk)")
	}

	for _, ip := range result.IPs {
		if ip.ASN.FirstSeen != nil {
			evidenceCount++
			asnAge := time.Since(*ip.ASN.FirstSeen)
			if asnAge < 365*24*time.Hour {
				score += 15
				reasons = append(reasons, "New ASN < 1 year (high risk)")
				break
			}
		}
	}

	maxSANs := 0
	for _, ip := range result.IPs {
		if len(ip.TLSCertSANs) > maxSANs {
			maxSANs = len(ip.TLSCertSANs)
		}
	}
	if maxSANs >= 10 {
		evidenceCount++
		score += 10
		reasons = append(reasons, "Shared hosting: >= 10 cert SANs (moderate risk)")
	}

	if len(result.IPs) > 0 {
		evidenceCount++
		isKnownProvider := false
		for _, ip := range result.IPs {
			asnName := strings.ToLower(ip.ASN.Name)
			for provider := range knownHostingProviders {
				if strings.Contains(asnName, provider) {
					isKnownProvider = true
					break
				}
			}
		}
		if isKnownProvider && maxSANs >= 5 {
			score += 5
			reasons = append(reasons, "Known hosting provider with shared hosting (low risk)")
		}
	}

	if result.WHOIS.Private {
		evidenceCount++
		score += 5
		reasons = append(reasons, "Private/redacted WHOIS (low risk)")
	}

	if len(result.DNS.NS) > 1 {
		evidenceCount++
		nsCountries := make(map[string]bool)
		for _, ns := range result.DNS.NS {
			parts := strings.Split(ns, ".")
			if len(parts) >= 2 {
				tld := parts[len(parts)-2]
				nsCountries[tld] = true
			}
		}
		if len(nsCountries) > 2 {
			score += 5
			reasons = append(reasons, "Nameservers in multiple jurisdictions (low risk)")
		}
	}

	uniqueASNs := make(map[int]bool)
	for _, ip := range result.IPs {
		if ip.ASN.ASN > 0 {
			uniqueASNs[ip.ASN.ASN] = true
		}
	}
	if len(result.IPs) == 1 && len(uniqueASNs) == 1 {
		evidenceCount++
		score += 5
		reasons = append(reasons, "Minimal infrastructure diversity (low risk)")
	}

	if !result.WHOIS.CreationDate.IsZero() && result.WHOIS.Private {
		age := time.Since(result.WHOIS.CreationDate)
		hasCheapTLD := false
		for tld := range cheapTLDs {
			if strings.HasSuffix(result.Domain, tld) {
				hasCheapTLD = true
				break
			}
		}
		if age < 30*24*time.Hour && hasCheapTLD {
			score += 30
			reasons = append(reasons, "Black flag: new domain + cheap TLD + private WHOIS (critical risk)")
			evidenceCount++
		}
	}

	confidence := "low"
	if evidenceCount >= 5 {
		confidence = "medium"
	}
	if evidenceCount >= 8 {
		confidence = "high"
	}

	if score > 100 {
		score = 100
	}

	if len(reasons) == 0 {
		reasons = append(reasons, "Insufficient data for risk assessment")
	}

	return score, reasons, confidence
}
