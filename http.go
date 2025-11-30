package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type HTTPClient struct {
	client *http.Client
}

func NewHTTPClient(timeout time.Duration) *HTTPClient {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
		MaxIdleConns:       10,
		IdleConnTimeout:    30 * time.Second,
		DisableCompression: true,
		DisableKeepAlives:  false,
	}

	return &HTTPClient{
		client: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return http.ErrUseLastResponse
				}
				return nil
			},
		},
	}
}

func (h *HTTPClient) Probe(ctx context.Context, ip, host string) (string, string) {
	urls := []string{
		fmt.Sprintf("https://%s", ip),
		fmt.Sprintf("http://%s", ip),
	}

	for _, url := range urls {
		title, server := h.fetch(ctx, url, host)
		if title != "" || server != "" {
			return title, server
		}
	}

	return "", ""
}

func (h *HTTPClient) fetch(ctx context.Context, url, host string) (string, string) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", ""
	}

	req.Host = host
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; DomainAnalyzer/1.0)")

	resp, err := h.client.Do(req)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()

	server := resp.Header.Get("Server")

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024*100))
	if err != nil {
		return "", server
	}

	title := extractTitle(string(body))
	return title, server
}

func extractTitle(html string) string {
	re := regexp.MustCompile(`(?i)<title[^>]*>([^<]+)</title>`)
	matches := re.FindStringSubmatch(html)
	if len(matches) > 1 {
		return strings.TrimSpace(matches[1])
	}
	return ""
}
