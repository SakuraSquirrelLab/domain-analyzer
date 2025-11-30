# Quick Start Guide

## Installation

### Option 1: Build from Source

```bash
git clone https://github.com/yourusername/domain-analyzer.git
cd domain-analyzer
go build -o domain-analyzer
./domain-analyzer --help
```

### Option 2: Using Docker

```bash
git clone https://github.com/yourusername/domain-analyzer.git
cd domain-analyzer
docker build -t domain-analyzer .
docker run --rm domain-analyzer --help
```

### Option 3: Using Makefile

```bash
make build
make test
make run
```

## Basic Usage

### Analyze a Single Domain

```bash
./domain-analyzer --domain example.com
```

This will display a comprehensive analysis including:
- DNS records (A, AAAA, NS, MX, TXT, SOA)
- WHOIS information (registrar, dates, org)
- IP infrastructure (PTR, ASN, TLS certificates)
- Risk assessment with score and reasons

### Save Results to JSON

```bash
./domain-analyzer --domain example.com --output-json results.json
```

### Generate a Network Graph

```bash
./domain-analyzer --domain example.com --output-dot graph.dot
dot -Tpng graph.dot -o graph.png
```

### Analyze Multiple Domains

Create a file `domains.txt`:
```
example.com
google.com
github.com
```

Run analysis:
```bash
./domain-analyzer --input-file domains.txt --output-json batch.json
```

### Adjust Performance Settings

```bash
./domain-analyzer \
  --domain example.com \
  --timeout 20 \
  --concurrency 5 \
  --verbose
```

## Understanding Risk Scores

### Low Risk (0-30)
- Established domains with long history
- Complete DNS infrastructure
- Known hosting providers
- Public WHOIS information

### Medium Risk (31-60)
- Newer domains (1-2 years)
- Some cheap TLDs
- Shared hosting indicators
- Minimal infrastructure

### High Risk (61-100)
- Very new domains (<90 days)
- Disposable TLDs (.xyz, .top, etc.)
- Private WHOIS
- Multiple risk factors combined
- Black flag triggers

## Docker Usage

### Basic Run

```bash
docker run --rm domain-analyzer --domain example.com
```

### With Output Files

```bash
docker run --rm -v $(pwd):/output domain-analyzer \
  --domain example.com \
  --output-json /output/results.json \
  --output-dot /output/graph.dot
```

### Interactive Shell

```bash
docker run --rm -it --entrypoint /bin/sh domain-analyzer
```

## Testing

### Run Unit Tests

```bash
go test -v
```

### Run Integration Tests (requires network)

```bash
NETWORK_TESTS=1 go test -v -timeout 60s
```

### Check Test Coverage

```bash
go test -cover -coverprofile=coverage.out
go tool cover -html=coverage.out
```

## Common Workflows

### Security Audit

Analyze suspicious domains and generate reports:

```bash
for domain in suspicious1.xyz suspicious2.top suspicious3.trade; do
  ./domain-analyzer --domain "$domain" \
    --output-json "audit-${domain}.json" \
    --verbose
done
```

### Infrastructure Mapping

Map out an organization's infrastructure:

```bash
./domain-analyzer \
  --input-file company-domains.txt \
  --output-json infrastructure-map.json \
  --output-dot infrastructure-graph.dot \
  --concurrency 20
```

### Phishing Detection

Check potential phishing domains:

```bash
./domain-analyzer \
  --domain suspicious-bank-login.xyz \
  --verbose
```

Look for:
- High risk score (>60)
- New domain (<90 days)
- Cheap TLD
- Private WHOIS
- Shared hosting

## Cache Management

### View Cache Location

```bash
ls -la ~/.cache/domain-analyzer/
```

### Clear Cache

```bash
rm -rf ~/.cache/domain-analyzer/
```

### Use Custom Cache

```bash
./domain-analyzer \
  --domain example.com \
  --cache-dir /tmp/my-cache
```

## Troubleshooting

### Timeout Errors

Increase timeout:
```bash
./domain-analyzer --domain example.com --timeout 30
```

### Rate Limiting

The tool automatically rate-limits to 1 request/second per host. For faster results, increase concurrency:
```bash
./domain-analyzer --input-file domains.txt --concurrency 20
```

### WHOIS Failures

Some TLDs have different WHOIS servers. The tool will try multiple sources, but some may fail. Check verbose output:
```bash
./domain-analyzer --domain example.xyz --verbose
```

### TLS/Certificate Errors

If port 443 is blocked or filtered:
- Check firewall rules
- Try from different network
- Results will show empty TLS cert data

## Advanced Usage

### Custom DNS Resolver

Edit `dns.go` to specify custom resolver (e.g., 8.8.8.8)

### Extending Risk Rules

Edit `risk.go` to adjust:
- Risk weights
- Cheap TLD list
- Known hosting providers
- Scoring thresholds

### Graph Visualization

Convert DOT to various formats:

```bash
dot -Tpng graph.dot -o graph.png
dot -Tsvg graph.dot -o graph.svg
dot -Tpdf graph.dot -o graph.pdf
```

Use interactive viewers:
```bash
xdot graph.dot
```

## Next Steps

- Read the full [README.md](README.md) for detailed documentation
- Check [EXAMPLE_OUTPUT.md](EXAMPLE_OUTPUT.md) for sample results
- Review test files for usage examples
- Contribute improvements via GitHub

## Support

- GitHub Issues: Report bugs and feature requests
- Documentation: See README.md
- Examples: See tests and example files