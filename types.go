package main

import "time"

type DomainResult struct {
	Domain      string     `json:"domain"`
	DNS         DNSRecords `json:"dns"`
	WHOIS       WHOISInfo  `json:"whois"`
	IPs         []IPInfo   `json:"ips"`
	Graph       Graph      `json:"graph"`
	RiskScore   int        `json:"risk_score"`
	RiskReasons []string   `json:"risk_reasons"`
	Confidence  string     `json:"confidence"`
	Timestamp   time.Time  `json:"timestamp"`
}

type DNSRecords struct {
	A     []string `json:"A"`
	AAAA  []string `json:"AAAA"`
	CNAME []string `json:"CNAME"`
	NS    []string `json:"NS"`
	MX    []string `json:"MX"`
	TXT   []string `json:"TXT"`
	SOA   string   `json:"SOA"`
}

type WHOISInfo struct {
	Registrar    string    `json:"registrar"`
	CreationDate time.Time `json:"creation_date"`
	ExpiryDate   time.Time `json:"expiry_date"`
	Country      string    `json:"country"`
	Org          string    `json:"org"`
	Private      bool      `json:"private"`
	Raw          string    `json:"raw"`
}

type IPInfo struct {
	IP          string   `json:"ip"`
	PTR         string   `json:"ptr"`
	ASN         ASNInfo  `json:"asn"`
	TLSCertSANs []string `json:"tls_cert_sans"`
	HTTPTitle   string   `json:"http_title"`
	HTTPServer  string   `json:"http_server"`
}

type ASNInfo struct {
	ASN       int        `json:"asn"`
	Name      string     `json:"name"`
	FirstSeen *time.Time `json:"first_seen"`
}

type Graph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

type Node struct {
	ID       string            `json:"id"`
	Type     string            `json:"type"`
	Label    string            `json:"label"`
	Metadata map[string]string `json:"metadata"`
}

type Edge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label"`
}
