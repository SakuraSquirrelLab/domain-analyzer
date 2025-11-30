package main

import (
	"context"
	"net"
	"strings"
	"time"
)

type DNSClient struct {
	resolver *net.Resolver
	timeout  time.Duration
}

func NewDNSClient(timeout time.Duration) *DNSClient {
	return &DNSClient{
		resolver: &net.Resolver{
			PreferGo: true,
		},
		timeout: timeout,
	}
}

func (d *DNSClient) QueryA(ctx context.Context, domain string) []string {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	ips, err := d.resolver.LookupIP(ctx, "ip4", domain)
	if err != nil {
		return nil
	}

	var result []string
	for _, ip := range ips {
		result = append(result, ip.String())
	}
	return result
}

func (d *DNSClient) QueryAAAA(ctx context.Context, domain string) []string {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	ips, err := d.resolver.LookupIP(ctx, "ip6", domain)
	if err != nil {
		return nil
	}

	var result []string
	for _, ip := range ips {
		result = append(result, ip.String())
	}
	return result
}

func (d *DNSClient) QueryCNAME(ctx context.Context, domain string) []string {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	cname, err := d.resolver.LookupCNAME(ctx, domain)
	if err != nil || cname == domain+"." || cname == domain {
		return nil
	}
	return []string{cname}
}

func (d *DNSClient) QueryNS(ctx context.Context, domain string) []string {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	ns, err := d.resolver.LookupNS(ctx, domain)
	if err != nil {
		return nil
	}

	var result []string
	for _, n := range ns {
		result = append(result, n.Host)
	}
	return result
}

func (d *DNSClient) QueryMX(ctx context.Context, domain string) []string {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	mx, err := d.resolver.LookupMX(ctx, domain)
	if err != nil {
		return nil
	}

	var result []string
	for _, m := range mx {
		result = append(result, m.Host)
	}
	return result
}

func (d *DNSClient) QueryTXT(ctx context.Context, domain string) []string {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	txt, err := d.resolver.LookupTXT(ctx, domain)
	if err != nil {
		return nil
	}
	return txt
}

func (d *DNSClient) QuerySOA(ctx context.Context, domain string) string {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	ns, err := d.resolver.LookupNS(ctx, domain)
	if err != nil || len(ns) == 0 {
		return ""
	}

	return ns[0].Host
}

func (d *DNSClient) QueryPTR(ctx context.Context, ip string) string {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	names, err := d.resolver.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ip
	}

	return strings.TrimSuffix(names[0], ".")
}
