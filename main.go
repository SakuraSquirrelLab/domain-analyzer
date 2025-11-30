package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Config struct {
	Domain      string
	InputFile   string
	OutputJSON  string
	OutputDOT   string
	Timeout     int
	Concurrency int
	CacheDir    string
	NoNetwork   bool
	Verbose     bool
	Quiet       bool
}

func main() {
	cfg := parseFlags()

	if cfg.NoNetwork {
		fmt.Println("Running in offline mode (tests only)")
		os.Exit(0)
	}

	cache, err := NewCache(cfg.CacheDir, 24*time.Hour)
	if err != nil {
		fatal("Failed to initialize cache: %v", err)
	}

	analyzer := NewAnalyzer(cfg, cache)

	domains := getDomains(cfg)
	if len(domains) == 0 {
		fatal("No domains specified. Use --domain or --input-file")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.Timeout*len(domains))*time.Second)
	defer cancel()

	results := analyzer.AnalyzeDomains(ctx, domains)

	if cfg.OutputJSON != "" {
		writeJSON(cfg.OutputJSON, results)
	}

	if cfg.OutputDOT != "" {
		writeDOT(cfg.OutputDOT, results)
	}

	if !cfg.Quiet {
		printResults(results)
	}
}

func parseFlags() Config {
	cfg := Config{}
	flag.StringVar(&cfg.Domain, "domain", "", "Single domain to analyze")
	flag.StringVar(&cfg.InputFile, "input-file", "", "File with domains (one per line)")
	flag.StringVar(&cfg.OutputJSON, "output-json", "", "Output JSON file")
	flag.StringVar(&cfg.OutputDOT, "output-dot", "", "Output DOT file")
	flag.IntVar(&cfg.Timeout, "timeout", 10, "Timeout in seconds per domain")
	flag.IntVar(&cfg.Concurrency, "concurrency", 10, "Max concurrent operations")
	flag.StringVar(&cfg.CacheDir, "cache-dir", filepath.Join(os.Getenv("HOME"), ".cache", "domain-analyzer"), "Cache directory")
	flag.BoolVar(&cfg.NoNetwork, "no-network", false, "Run offline tests only")
	flag.BoolVar(&cfg.Verbose, "verbose", false, "Verbose output")
	flag.BoolVar(&cfg.Quiet, "quiet", false, "Suppress console output")
	flag.Parse()
	return cfg
}

func getDomains(cfg Config) []string {
	var domains []string

	if cfg.Domain != "" {
		domains = append(domains, cfg.Domain)
	}

	if cfg.InputFile != "" {
		data, err := os.ReadFile(cfg.InputFile)
		if err != nil {
			fatal("Failed to read input file: %v", err)
		}
		lines := strings.Split(string(data), "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				domains = append(domains, line)
			}
		}
	}

	return domains
}

func writeJSON(path string, results []*DomainResult) {
	data, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		fatal("Failed to marshal JSON: %v", err)
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		fatal("Failed to write JSON: %v", err)
	}
}

func writeDOT(path string, results []*DomainResult) {
	f, err := os.Create(path)
	if err != nil {
		fatal("Failed to create DOT file: %v", err)
	}
	defer f.Close()

	fmt.Fprintln(f, "digraph DomainInfrastructure {")
	fmt.Fprintln(f, "  rankdir=LR;")
	fmt.Fprintln(f, "  node [shape=box];")

	nodeIDs := make(map[string]string)
	nextID := 0

	getNodeID := func(label string) string {
		if id, ok := nodeIDs[label]; ok {
			return id
		}
		id := fmt.Sprintf("n%d", nextID)
		nextID++
		nodeIDs[label] = id
		return id
	}

	for _, result := range results {
		domainID := getNodeID(result.Domain)
		fmt.Fprintf(f, "  %s [label=\"%s\" shape=ellipse color=blue];\n", domainID, result.Domain)

		for _, ip := range result.IPs {
			ipID := getNodeID(ip.IP)
			fmt.Fprintf(f, "  %s [label=\"%s\" shape=box color=green];\n", ipID, ip.IP)
			fmt.Fprintf(f, "  %s -> %s [label=\"A/AAAA\"];\n", domainID, ipID)

			if ip.ASN.ASN > 0 {
				asnID := getNodeID(fmt.Sprintf("AS%d", ip.ASN.ASN))
				fmt.Fprintf(f, "  %s [label=\"AS%d\\n%s\" shape=diamond color=red];\n", asnID, ip.ASN.ASN, escape(ip.ASN.Name))
				fmt.Fprintf(f, "  %s -> %s [label=\"origin\"];\n", ipID, asnID)
			}

			for _, san := range ip.TLSCertSANs {
				if san != result.Domain {
					sanID := getNodeID(san)
					fmt.Fprintf(f, "  %s [label=\"%s\" shape=ellipse color=orange];\n", sanID, san)
					fmt.Fprintf(f, "  %s -> %s [label=\"SAN\" style=dashed];\n", ipID, sanID)
				}
			}
		}

		for _, ns := range result.DNS.NS {
			nsID := getNodeID(ns)
			fmt.Fprintf(f, "  %s [label=\"%s\" shape=hexagon color=purple];\n", nsID, ns)
			fmt.Fprintf(f, "  %s -> %s [label=\"NS\"];\n", domainID, nsID)
		}
	}

	fmt.Fprintln(f, "}")
}

func escape(s string) string {
	s = strings.ReplaceAll(s, "\"", "\\\"")
	s = strings.ReplaceAll(s, "\n", "\\n")
	return s
}

func printResults(results []*DomainResult) {
	for _, result := range results {
		fmt.Println(strings.Repeat("=", 80))
		fmt.Printf("DOMAIN: %s\n", result.Domain)
		fmt.Println(strings.Repeat("=", 80))

		fmt.Printf("\nRISK SCORE: %d/100 (confidence: %s)\n", result.RiskScore, result.Confidence)
		fmt.Println("\nRisk Reasons:")
		for _, reason := range result.RiskReasons {
			fmt.Printf("  - %s\n", reason)
		}

		fmt.Println("\nDNS Records:")
		fmt.Printf("  A:     %s\n", strings.Join(result.DNS.A, ", "))
		fmt.Printf("  AAAA:  %s\n", strings.Join(result.DNS.AAAA, ", "))
		fmt.Printf("  NS:    %s\n", strings.Join(result.DNS.NS, ", "))
		fmt.Printf("  MX:    %s\n", strings.Join(result.DNS.MX, ", "))

		fmt.Println("\nWHOIS:")
		fmt.Printf("  Registrar:     %s\n", result.WHOIS.Registrar)
		fmt.Printf("  Creation Date: %s\n", result.WHOIS.CreationDate)
		fmt.Printf("  Expiry Date:   %s\n", result.WHOIS.ExpiryDate)

		fmt.Println("\nIP Infrastructure:")
		for _, ip := range result.IPs {
			fmt.Printf("\n  IP: %s\n", ip.IP)
			fmt.Printf("    PTR: %s\n", ip.PTR)
			fmt.Printf("    ASN: AS%d - %s\n", ip.ASN.ASN, ip.ASN.Name)
			if len(ip.TLSCertSANs) > 0 {
				fmt.Printf("    Cert SANs: %s\n", strings.Join(ip.TLSCertSANs, ", "))
			}
			if ip.HTTPTitle != "" {
				fmt.Printf("    HTTP Title: %s\n", ip.HTTPTitle)
			}
		}

		fmt.Println()
	}
}

func fatal(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "ERROR: "+format+"\n", args...)
	os.Exit(1)
}
