# Domain Infrastructure Analyzer

A comprehensive CLI tool for analyzing domain infrastructure using public protocols. The tool performs DNS enumeration, WHOIS lookups, TLS certificate inspection, HTTP probing, and ASN/BGP analysis to generate risk profiles and connectivity graphs.

## Features

- **DNS Enumeration**: A, AAAA, CNAME, NS, MX, TXT, SOA records
- **WHOIS Analysis**: Domain registration data via port 43
- **TLS Certificate Inspection**: SAN extraction from HTTPS endpoints
- **HTTP Probing**: Title and server header collection
- **ASN/BGP Lookup**: Origin AS and network information
- **Risk Profiling**: Automated risk scoring based on multiple heuristics
- **Graph Export**: DOT and JSON formats for visualization
- **Caching**: On-disk caching with configurable TTL
- **Rate Limiting**: Polite rate-limiting per remote host
- **No API Keys Required**: Uses only public protocols

## Requirements

- Go 1.21 or later
- Docker (optional, for containerized execution)

## Installation

### From Source

```bash
git clone https://github.com/yourusername/domain-analyzer
cd domain-analyzer
go build -o domain-analyzer
```

### Using Docker

```bash
docker build -t domain-analyzer .
```

## Usage

### Basic Usage

Analyze a single domain:

```bash
./domain-analyzer --domain example.com
```

Analyze multiple domains from a file:

```bash
./domain-analyzer --input-file domains.txt --output-json results.json
```

### CLI Flags

- `--domain <domain>` - Single domain to analyze
- `--input-file <path>` - File with domains (one per line)
- `--output-json <file>` - Output results as JSON
- `--output-dot <file>` - Output graph in DOT format
- `--timeout <seconds>` - Timeout per domain (default: 10)
- `--concurrency <n>` - Max concurrent operations (default: 10)
- `--cache-dir <path>` - Cache directory (default: ~/.cache/domain-analyzer)
- `--no-network` - Run offline tests only
- `--verbose` - Verbose output
- `--quiet` - Suppress console output

### Examples

**Analyze with all outputs:**

```bash
./domain-analyzer --domain example.com \
  --output-json report.json \
  --output-dot graph.dot \
  --verbose
```

**Batch analysis:**

```bash
echo -e "example.com\nexample.org\nexample.net" > domains.txt
./domain-analyzer --input-file domains.txt \
  --output-json batch-results.json \
  --concurrency 5
```

**Docker usage:**

```bash
docker run --rm -v $(pwd):/data domain-analyzer \
  --domain example.com \
  --output-json /data/results.json
```

## Output Formats

### JSON Output

The JSON output contains complete analysis results:

```json
{
  "domain": "example.com",
  "dns": {
    "A": ["93.184.216.34"],
    "AAAA": ["2606:2800:220:1:248:1893:25c8:1946"],
    "CNAME": [],
    "NS": ["a.iana-servers.net.", "b.iana-servers.net."],
    "MX": [],
    "TXT": ["v=spf1 -all"],
    "SOA": "a.iana-servers.net."
  },
  "whois": {
    "registrar": "RESERVED-Internet Assigned Numbers Authority",
    "creation_date": "1995-08-14T04:00:00Z",
    "expiry_date": "2024-08-13T04:00:00Z",
    "country": "",
    "org": "",
    "private": false,
    "raw": "..."
  },
  "ips": [
    {
      "ip": "93.184.216.34",
      "ptr": "93.184.216.34",
      "asn": {
        "asn": 15133,
        "name": "Edgecast Networks",
        "first_seen": null
      },
      "tls_cert_sans": ["example.com", "www.example.com"],
      "http_title": "Example Domain",
      "http_server": "ECS"
    }
  ],
  "graph": {
    "nodes": [...],
    "edges": [...]
  },
  "risk_score": 5,
  "risk_reasons": [
    "Domain age > 1 year (safe)",
    "Minimal DNS records (low risk)"
  ],
  "confidence": "medium",
  "timestamp": "2024-01-15T10:30:00Z"
}
```

### DOT Graph Output

The DOT output can be visualized with Graphviz:

```bash
dot -Tpng graph.dot -o graph.png
```

## Risk Scoring

The tool calculates a risk score (0-100) based on multiple signals:

| Signal | Risk Points | Description |
|--------|-------------|-------------|
| Domain age < 90 days | +20 | Very new domain |
| Domain age < 1 year | +5 | Recently registered |
| Expiry < 90 days | +10 | Short remaining registration |
| Cheap TLD (.xyz, .top, etc.) | +10 | Disposable domain extension |
| Minimal DNS records | +5 | Limited infrastructure |
| New ASN < 1 year | +15 | Recently allocated AS |
| Shared hosting (≥10 SANs) | +10 | Many domains on same IP |
| Known hosting provider | +5 | Commercial shared hosting |
| Private WHOIS | +5 | Redacted registration |
| Multiple NS jurisdictions | +5 | Nameservers in different countries |
| Minimal diversity (1 IP, 1 ASN) | +5 | Single point of infrastructure |
| Black flag combo | +30 | New + cheap TLD + private WHOIS |

**Confidence Levels:**
- Low: < 5 signals collected
- Medium: 5-7 signals collected
- High: ≥ 8 signals collected

## Testing

### Unit Tests

Run unit tests without network access:

```bash
go test -v
```

### Integration Tests

Run integration tests with network access:

```bash
NETWORK_TESTS=1 go test -v
```

### Test Coverage

```bash
go test -cover
```

## Cache Management

The tool caches DNS, WHOIS, and TLS results for 24 hours by default. Clear the cache:

```bash
rm -rf ~/.cache/domain-analyzer
```

Custom cache location:

```bash
./domain-analyzer --domain example.com --cache-dir /tmp/my-cache
```

## Public Endpoints Used

The tool queries the following public endpoints without requiring API keys:

1. **DNS Servers**: System resolver or custom resolver
2. **WHOIS Port 43**: whois.verisign-grs.com, whois.iana.org, and TLD-specific servers
3. **Regional WHOIS**: whois.arin.net, whois.ripe.net, whois.apnic.net, whois.lacnic.net, whois.afrinic.net
4. **TLS/HTTPS**: Direct connections to port 443 of resolved IPs
5. **HTTP/HTTPS**: Direct connections for title/header extraction

## Limitations

- No commercial API dependencies
- WHOIS parsing is heuristic-based (format varies by registrar)
- ASN age detection is best-effort
- TLS inspection requires port 443 to be open
- Zone transfers (AXFR) typically fail (expected)
- Rate-limited to 1 request/second per host

## License

MIT License - see LICENSE file

## Contributing

Contributions welcome! Please ensure:

1. No inline comments in code
2. All tests pass
3. No external API keys introduced
4. Follow existing code structure

## Support

For issues and feature requests, please use the GitHub issue tracker.

## Acknowledgments

This tool uses only public protocols and respects rate limits. All data collection is performed through standard network interactions without requiring authentication or commercial API access.