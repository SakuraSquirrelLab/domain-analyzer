package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

type WHOISClient struct {
	timeout time.Duration
}

func NewWHOISClient(timeout time.Duration) *WHOISClient {
	return &WHOISClient{timeout: timeout}
}

func (w *WHOISClient) Query(ctx context.Context, domain string) (string, error) {
	server := w.getWHOISServer(domain)
	return w.queryServer(ctx, server, domain)
}

func (w *WHOISClient) QueryIP(ctx context.Context, ip string) (string, error) {
	servers := []string{
		"whois.arin.net",
		"whois.ripe.net",
		"whois.apnic.net",
		"whois.lacnic.net",
		"whois.afrinic.net",
	}

	var lastErr error
	for _, server := range servers {
		result, err := w.queryServer(ctx, server, ip)
		if err == nil && len(result) > 100 {
			return result, nil
		}
		lastErr = err
	}

	return "", lastErr
}

func (w *WHOISClient) getWHOISServer(domain string) string {
	parts := strings.Split(domain, ".")
	if len(parts) < 2 {
		return "whois.iana.org"
	}

	tld := parts[len(parts)-1]

	tldServers := map[string]string{
		"com":    "whois.verisign-grs.com",
		"net":    "whois.verisign-grs.com",
		"org":    "whois.pir.org",
		"info":   "whois.afilias.net",
		"biz":    "whois.biz",
		"us":     "whois.nic.us",
		"uk":     "whois.nic.uk",
		"ca":     "whois.cira.ca",
		"de":     "whois.denic.de",
		"eu":     "whois.eu",
		"io":     "whois.nic.io",
		"me":     "whois.nic.me",
		"co":     "whois.nic.co",
		"xyz":    "whois.nic.xyz",
		"top":    "whois.nic.top",
		"online": "whois.nic.online",
		"site":   "whois.nic.site",
	}

	if server, ok := tldServers[tld]; ok {
		return server
	}

	return "whois.iana.org"
}

func (w *WHOISClient) queryServer(ctx context.Context, server, query string) (string, error) {
	dialer := &net.Dialer{
		Timeout: w.timeout,
	}

	conn, err := dialer.DialContext(ctx, "tcp", server+":43")
	if err != nil {
		return "", fmt.Errorf("failed to connect to %s: %w", server, err)
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(w.timeout))

	_, err = conn.Write([]byte(query + "\r\n"))
	if err != nil {
		return "", fmt.Errorf("failed to send query: %w", err)
	}

	response, err := io.ReadAll(conn)
	if err != nil {
		return "", fmt.Errorf("failed to read response: %w", err)
	}

	result := string(response)

	if strings.Contains(strings.ToLower(result), "refer:") {
		lines := strings.Split(result, "\n")
		for _, line := range lines {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "refer:") {
				parts := strings.SplitN(line, ":", 2)
				if len(parts) == 2 {
					referServer := strings.TrimSpace(parts[1])
					referResult, err := w.queryServer(ctx, referServer, query)
					if err == nil {
						return referResult, nil
					}
				}
			}
		}
	}

	return result, nil
}
