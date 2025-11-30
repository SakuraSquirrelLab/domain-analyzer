package main

import (
	"context"
	"fmt"
	"sync"
	"time"
)

type Analyzer struct {
	cfg     Config
	cache   *Cache
	dns     *DNSClient
	whois   *WHOISClient
	tls     *TLSClient
	http    *HTTPClient
	limiter *RateLimiter
}

func NewAnalyzer(cfg Config, cache *Cache) *Analyzer {
	return &Analyzer{
		cfg:     cfg,
		cache:   cache,
		dns:     NewDNSClient(time.Duration(cfg.Timeout) * time.Second),
		whois:   NewWHOISClient(time.Duration(cfg.Timeout) * time.Second),
		tls:     NewTLSClient(time.Duration(cfg.Timeout) * time.Second),
		http:    NewHTTPClient(time.Duration(cfg.Timeout) * time.Second),
		limiter: NewRateLimiter(cfg.Concurrency),
	}
}

func (a *Analyzer) AnalyzeDomains(ctx context.Context, domains []string) []*DomainResult {
	results := make([]*DomainResult, len(domains))
	var wg sync.WaitGroup
	sem := make(chan struct{}, a.cfg.Concurrency)

	for i, domain := range domains {
		wg.Add(1)
		go func(idx int, d string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			if a.cfg.Verbose {
				fmt.Printf("Analyzing %s...\n", d)
			}

			result := a.AnalyzeDomain(ctx, d)
			results[idx] = result
		}(i, domain)
	}

	wg.Wait()
	return results
}

func (a *Analyzer) AnalyzeDomain(ctx context.Context, domain string) *DomainResult {
	result := &DomainResult{
		Domain:    domain,
		Timestamp: time.Now(),
	}

	result.DNS = a.collectDNS(ctx, domain)
	result.WHOIS = a.collectWHOIS(ctx, domain)

	ips := append(result.DNS.A, result.DNS.AAAA...)
	result.IPs = a.collectIPInfo(ctx, domain, ips)

	result.Graph = a.buildGraph(result)
	result.RiskScore, result.RiskReasons, result.Confidence = a.calculateRisk(result)

	return result
}

func (a *Analyzer) collectDNS(ctx context.Context, domain string) DNSRecords {
	cacheKey := fmt.Sprintf("dns:%s", domain)

	var records DNSRecords
	if a.cache.Get(cacheKey, &records) {
		return records
	}

	records.A = a.dns.QueryA(ctx, domain)
	records.AAAA = a.dns.QueryAAAA(ctx, domain)
	records.CNAME = a.dns.QueryCNAME(ctx, domain)
	records.NS = a.dns.QueryNS(ctx, domain)
	records.MX = a.dns.QueryMX(ctx, domain)
	records.TXT = a.dns.QueryTXT(ctx, domain)
	records.SOA = a.dns.QuerySOA(ctx, domain)

	a.cache.Set(cacheKey, records)
	return records
}

func (a *Analyzer) collectWHOIS(ctx context.Context, domain string) WHOISInfo {
	cacheKey := fmt.Sprintf("whois:%s", domain)

	var info WHOISInfo
	if a.cache.Get(cacheKey, &info) {
		return info
	}

	a.limiter.Wait("whois")
	raw, err := a.whois.Query(ctx, domain)
	if err != nil {
		if a.cfg.Verbose {
			fmt.Printf("WHOIS query failed for %s: %v\n", domain, err)
		}
		return info
	}

	info = parseWHOIS(raw)
	info.Raw = raw

	a.cache.Set(cacheKey, info)
	return info
}

func (a *Analyzer) collectIPInfo(ctx context.Context, domain string, ips []string) []IPInfo {
	var infos []IPInfo
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, ip := range ips {
		wg.Add(1)
		go func(ipAddr string) {
			defer wg.Done()

			info := IPInfo{IP: ipAddr}

			cacheKey := fmt.Sprintf("ip:%s", ipAddr)
			if !a.cache.Get(cacheKey, &info) {
				info.PTR = a.dns.QueryPTR(ctx, ipAddr)
				info.ASN = a.collectASN(ctx, ipAddr)
				info.TLSCertSANs = a.collectTLSInfo(ctx, domain, ipAddr)
				info.HTTPTitle, info.HTTPServer = a.collectHTTPInfo(ctx, domain, ipAddr)

				a.cache.Set(cacheKey, info)
			}

			mu.Lock()
			infos = append(infos, info)
			mu.Unlock()
		}(ip)
	}

	wg.Wait()
	return infos
}

func (a *Analyzer) collectASN(ctx context.Context, ip string) ASNInfo {
	cacheKey := fmt.Sprintf("asn:%s", ip)

	var info ASNInfo
	if a.cache.Get(cacheKey, &info) {
		return info
	}

	a.limiter.Wait("whois")
	raw, err := a.whois.QueryIP(ctx, ip)
	if err != nil {
		return info
	}

	info = parseASN(raw)
	a.cache.Set(cacheKey, info)
	return info
}

func (a *Analyzer) collectTLSInfo(ctx context.Context, domain, ip string) []string {
	cacheKey := fmt.Sprintf("tls:%s:%s", domain, ip)

	var sans []string
	if a.cache.Get(cacheKey, &sans) {
		return sans
	}

	a.limiter.Wait(ip)
	cert, err := a.tls.GetCertificate(ctx, ip, domain)
	if err != nil {
		return sans
	}

	sans = extractSANs(cert)
	a.cache.Set(cacheKey, sans)
	return sans
}

func (a *Analyzer) collectHTTPInfo(ctx context.Context, domain, ip string) (string, string) {
	cacheKey := fmt.Sprintf("http:%s:%s", domain, ip)

	type httpCache struct {
		Title  string
		Server string
	}

	var cached httpCache
	if a.cache.Get(cacheKey, &cached) {
		return cached.Title, cached.Server
	}

	a.limiter.Wait(ip)
	title, server := a.http.Probe(ctx, ip, domain)

	cached = httpCache{Title: title, Server: server}
	a.cache.Set(cacheKey, cached)

	return title, server
}

func (a *Analyzer) buildGraph(result *DomainResult) Graph {
	graph := Graph{
		Nodes: []Node{},
		Edges: []Edge{},
	}

	domainNode := Node{
		ID:    result.Domain,
		Type:  "domain",
		Label: result.Domain,
		Metadata: map[string]string{
			"creation_date": result.WHOIS.CreationDate.Format(time.RFC3339),
		},
	}
	graph.Nodes = append(graph.Nodes, domainNode)

	for _, ip := range result.IPs {
		ipNode := Node{
			ID:    ip.IP,
			Type:  "ip",
			Label: ip.IP,
			Metadata: map[string]string{
				"ptr": ip.PTR,
			},
		}
		graph.Nodes = append(graph.Nodes, ipNode)
		graph.Edges = append(graph.Edges, Edge{
			From:  result.Domain,
			To:    ip.IP,
			Label: "resolves_to",
		})

		if ip.ASN.ASN > 0 {
			asnID := fmt.Sprintf("AS%d", ip.ASN.ASN)
			asnNode := Node{
				ID:    asnID,
				Type:  "asn",
				Label: fmt.Sprintf("AS%d", ip.ASN.ASN),
				Metadata: map[string]string{
					"name": ip.ASN.Name,
				},
			}
			graph.Nodes = append(graph.Nodes, asnNode)
			graph.Edges = append(graph.Edges, Edge{
				From:  ip.IP,
				To:    asnID,
				Label: "origin_asn",
			})
		}

		for _, san := range ip.TLSCertSANs {
			if san != result.Domain {
				sanNode := Node{
					ID:    san,
					Type:  "domain",
					Label: san,
				}
				graph.Nodes = append(graph.Nodes, sanNode)
				graph.Edges = append(graph.Edges, Edge{
					From:  ip.IP,
					To:    san,
					Label: "cert_san",
				})
			}
		}
	}

	for _, ns := range result.DNS.NS {
		nsNode := Node{
			ID:    ns,
			Type:  "nameserver",
			Label: ns,
		}
		graph.Nodes = append(graph.Nodes, nsNode)
		graph.Edges = append(graph.Edges, Edge{
			From:  result.Domain,
			To:    ns,
			Label: "nameserver",
		})
	}

	return graph
}
