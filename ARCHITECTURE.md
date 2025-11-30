# Architecture Documentation

## Overview

Domain Infrastructure Analyzer is a production-ready CLI tool written in Go that performs comprehensive domain infrastructure analysis using only public protocols. The architecture emphasizes concurrency, caching, and polite rate-limiting while maintaining zero dependencies on external API keys or commercial services.

## System Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                         CLI Layer                            │
│  (main.go - flag parsing, output formatting)                │
└─────────────────────┬───────────────────────────────────────┘
                      │
┌─────────────────────▼───────────────────────────────────────┐
│                    Analyzer Core                             │
│  (analyzer.go - orchestration, concurrency control)         │
└─────┬──────┬──────┬──────┬──────┬──────┬──────┬───────────┘
      │      │      │      │      │      │      │
┌─────▼──┐ ┌─▼────┐ ┌▼────┐ ┌▼───┐ ┌▼───┐ ┌▼───┐ ┌▼─────────┐
│  DNS   │ │WHOIS │ │ TLS │ │HTTP│ │ASN │ │Risk│ │  Graph   │
│ Client │ │Client│ │Clnt │ │Clnt│ │Info│ │Calc│ │ Builder  │
└────────┘ └──────┘ └─────┘ └────┘ └────┘ └────┘ └──────────┘
      │        │        │      │      │      │         │
┌─────▼────────▼────────▼──────▼──────▼──────▼─────────▼─────┐
│                    Support Layer                             │
│  Cache, RateLimiter, Parsers                                │
└──────────────────────────────────────────────────────────────┘
```

## Component Description

### 1. CLI Layer (main.go)

**Responsibilities:**
- Parse command-line flags
- Read input files
- Initialize components
- Format and display output
- Coordinate results writing

**Key Functions:**
- `parseFlags()`: Parse CLI arguments
- `getDomains()`: Load domains from file or flag
- `writeJSON()`: Serialize results to JSON
- `writeDOT()`: Generate DOT graph format
- `printResults()`: Human-readable console output

### 2. Analyzer Core (analyzer.go)

**Responsibilities:**
- Orchestrate analysis workflow
- Manage concurrency with goroutines
- Coordinate data collection from clients
- Build comprehensive domain results

**Key Functions:**
- `AnalyzeDomains()`: Concurrent batch analysis
- `AnalyzeDomain()`: Single domain analysis
- `collectDNS()`: DNS record collection
- `collectWHOIS()`: WHOIS data collection
- `collectIPInfo()`: IP infrastructure analysis
- `collectASN()`: ASN lookup and parsing
- `collectTLSInfo()`: Certificate extraction
- `collectHTTPInfo()`: HTTP probing
- `buildGraph()`: Graph construction

**Concurrency Model:**
- Worker pool pattern with semaphore
- Configurable concurrency limit
- Context-based cancellation
- Per-domain goroutines for parallelism

### 3. DNS Client (dns.go)

**Responsibilities:**
- DNS query execution
- Multiple record type support
- Reverse DNS (PTR) lookups

**Key Functions:**
- `QueryA()`: IPv4 address records
- `QueryAAAA()`: IPv6 address records
- `QueryCNAME()`: Canonical name records
- `QueryNS()`: Name server records
- `QueryMX()`: Mail exchange records
- `QueryTXT()`: Text records
- `QuerySOA()`: Start of authority
- `QueryPTR()`: Reverse DNS lookup

**Implementation Details:**
- Uses Go's `net.Resolver`
- Configurable timeout per query
- Context-based cancellation
- Handles resolution failures gracefully

### 4. WHOIS Client (whois.go)

**Responsibilities:**
- WHOIS queries via port 43
- TLD-specific server selection
- Regional WHOIS server routing
- Follow referral chains

**Key Functions:**
- `Query()`: Domain WHOIS lookup
- `QueryIP()`: IP WHOIS lookup
- `getWHOISServer()`: TLD server mapping
- `queryServer()`: Raw TCP port 43 query

**Server Selection:**
- Static TLD-to-server mapping
- Fallback to IANA
- Regional servers for IP lookups (ARIN, RIPE, APNIC, LACNIC, AFRINIC)
- Automatic referral following

### 5. TLS Client (tls.go)

**Responsibilities:**
- TLS handshake execution
- Certificate retrieval
- SNI configuration

**Key Functions:**
- `GetCertificate()`: Fetch TLS certificate

**Implementation Details:**
- Direct TCP connection to port 443
- InsecureSkipVerify for analysis purposes
- Timeout configuration
- Returns full certificate chain

### 6. HTTP Client (http.go)

**Responsibilities:**
- HTTP/HTTPS probing
- Title extraction
- Server header collection
- Redirect following

**Key Functions:**
- `Probe()`: HTTP/HTTPS probe with host header
- `fetch()`: Execute HTTP request
- `extractTitle()`: Parse HTML title

**Implementation Details:**
- Custom User-Agent
- Host header manipulation
- 5-redirect limit
- Limited response body reading (100KB)
- InsecureSkipVerify for TLS

### 7. Parsers (parsers.go)

**Responsibilities:**
- WHOIS text parsing
- ASN information extraction
- Date format normalization
- Certificate SAN extraction

**Key Functions:**
- `parseWHOIS()`: Extract structured data from WHOIS
- `parseASN()`: Parse ASN information
- `parseDate()`: Multi-format date parsing
- `extractSANs()`: Certificate subject alternative names

**Parsing Strategy:**
- Heuristic-based (WHOIS format varies)
- Multiple date format support
- Regex-based field extraction
- Graceful failure handling

### 8. Risk Calculator (risk.go)

**Responsibilities:**
- Risk score computation
- Signal aggregation
- Confidence assessment
- Risk reason generation

**Key Functions:**
- `calculateRisk()`: Compute risk score and reasons

**Risk Signals:**

| Signal | Weight | Threshold |
|--------|--------|-----------|
| Domain age < 90 days | +20 | High risk |
| Domain age < 1 year | +5 | Moderate risk |
| Expiry < 90 days | +10 | Moderate risk |
| Cheap TLD | +10 | Moderate risk |
| Minimal DNS | +5 | Low risk |
| New ASN | +15 | High risk |
| Shared hosting (≥10 SANs) | +10 | Moderate risk |
| Known provider + shared | +5 | Low risk |
| Private WHOIS | +5 | Low risk |
| Multiple NS jurisdictions | +5 | Low risk |
| Minimal diversity | +5 | Low risk |
| Black flag combo | +30 | Critical risk |

**Confidence Calculation:**
- Low: < 5 signals
- Medium: 5-7 signals
- High: ≥ 8 signals

### 9. Cache System (cache.go)

**Responsibilities:**
- On-disk caching
- TTL management
- Key-value storage
- Automatic expiry

**Key Functions:**
- `Get()`: Retrieve cached value
- `Set()`: Store value with TTL
- `keyPath()`: Generate cache file path

**Implementation Details:**
- MD5-based key hashing
- JSON serialization
- Two-level directory structure
- Modification time-based TTL
- Default 24-hour TTL

### 10. Rate Limiter (ratelimiter.go)

**Responsibilities:**
- Per-host rate limiting
- Polite delay enforcement
- Last-call tracking

**Key Functions:**
- `Wait()`: Enforce rate limit before request

**Implementation Details:**
- 1 second minimum delay per host
- Thread-safe with mutex
- Per-host state tracking
- Automatic sleep calculation

### 11. Graph Builder (analyzer.go - buildGraph)

**Responsibilities:**
- Node and edge construction
- Metadata attachment
- Relationship mapping

**Node Types:**
- Domain (ellipse, blue)
- IP Address (box, green)
- ASN (diamond, red)
- Certificate SAN (ellipse, orange)
- Nameserver (hexagon, purple)

**Edge Types:**
- resolves_to (domain → IP)
- origin_asn (IP → ASN)
- cert_san (IP → domain)
- nameserver (domain → NS)

## Data Flow

### Single Domain Analysis Flow

```
1. User Input
   ↓
2. DNS Enumeration (parallel queries)
   ├─ A/AAAA records
   ├─ NS records
   ├─ MX records
   └─ TXT records
   ↓
3. WHOIS Lookup
   ├─ Port 43 query
   ├─ Parse registration data
   └─ Extract dates/registrar
   ↓
4. IP Infrastructure Analysis (per IP, parallel)
   ├─ PTR lookup
   ├─ ASN lookup (WHOIS for IP)
   ├─ TLS certificate fetch
   └─ HTTP probing
   ↓
5. Graph Construction
   ├─ Create nodes
   ├─ Create edges
   └─ Attach metadata
   ↓
6. Risk Assessment
   ├─ Aggregate signals
   ├─ Calculate score
   └─ Generate reasons
   ↓
7. Output Generation
   ├─ Console display
   ├─ JSON export
   └─ DOT graph export
```

### Caching Strategy

```
Query Key: "dns:example.com"
  ↓
Check Cache
  ├─ Hit: Return cached data
  └─ Miss: Execute query
      ↓
    Store in cache (24h TTL)
      ↓
    Return data
```

### Concurrency Model

```
Main Goroutine
  ↓
Spawn Domain Goroutines (limited by semaphore)
  ├─ Domain 1 Goroutine
  │   ├─ Spawn IP Goroutines
  │   └─ Aggregate results
  ├─ Domain 2 Goroutine
  │   ├─ Spawn IP Goroutines
  │   └─ Aggregate results
  └─ Domain N Goroutine
      ├─ Spawn IP Goroutines
      └─ Aggregate results
  ↓
Collect All Results
```

## Error Handling

### Strategy
- Non-fatal errors: Log and continue
- Fatal errors: Exit with message
- Network timeouts: Configurable per client
- Context cancellation: Propagate through all layers

### Examples
```go
result, err := client.Query(ctx, domain)
if err != nil {
    if cfg.Verbose {
        log.Printf("Query failed: %v", err)
    }
    return emptyResult
}
```

## Testing Strategy

### Unit Tests
- Parser functions (WHOIS, ASN, date)
- Risk calculation logic
- Certificate SAN extraction
- Cache operations

### Integration Tests
- Require network access
- Test against public domains (example.com)
- Verify end-to-end flow
- Enabled with `NETWORK_TESTS=1`

### Test Fixtures
- Sample WHOIS responses
- Mock certificates
- Expected risk scores
- Graph structures

## Performance Characteristics

### Typical Performance
- Single domain: 5-15 seconds
- Batch (10 domains): 30-60 seconds
- Concurrency scaling: Linear up to ~20 workers

### Bottlenecks
1. Network I/O (WHOIS, DNS, TLS)
2. Rate limiting (1 req/sec per host)
3. Cache misses on first run

### Optimization Strategies
- Aggressive caching (24h TTL)
- Concurrent IP analysis
- Early return on timeouts
- Minimal response parsing

## Security Considerations

### TLS Verification
- InsecureSkipVerify used for analysis
- Certificates collected, not validated
- Purpose: inspection, not secure communication

### WHOIS Privacy
- Respects rate limits
- No aggressive retries
- Honors referral chains

### Data Handling
- No persistent storage beyond cache
- No external API calls
- All data from public sources

## Extensibility Points

### Adding New Risk Signals
1. Edit `risk.go`
2. Add signal detection logic
3. Assign weight
4. Update documentation

### Supporting New TLDs
1. Edit `whois.go`
2. Add TLD-to-server mapping
3. Test with sample domains

### Custom Parsers
1. Edit `parsers.go`
2. Add parsing function
3. Handle format variations
4. Add unit tests

## Deployment Options

### Standalone Binary
```bash
go build -o domain-analyzer
./domain-analyzer --domain example.com
```

### Docker Container
```bash
docker build -t domain-analyzer .
docker run domain-analyzer --domain example.com
```

### Scheduled Analysis
```bash
crontab -e
0 2 * * * /path/to/domain-analyzer --input-file /path/to/domains.txt --output-json /path/to/results.json
```

## Future Enhancements

### Potential Features
- RDAP support (structured WHOIS replacement)
- BGP route visibility analysis
- Historical data tracking
- Alerting on risk threshold
- Web UI for visualization
- API server mode
- Plugins/modules system

### Performance Improvements
- Connection pooling
- Smart cache preloading
- Adaptive rate limiting
- Result streaming

## References

### RFCs and Standards
- RFC 1035: DNS
- RFC 3912: WHOIS
- RFC 5280: X.509 Certificates
- RFC 7480-7483: RDAP

### Go Packages Used
- `net`: DNS resolution, TCP connections
- `crypto/tls`: TLS handshake
- `net/http`: HTTP client
- `encoding/json`: JSON serialization
- `crypto/md5`: Cache key hashing
- `context`: Cancellation propagation

## Maintainer Notes

### Code Standards
- No inline comments
- Clear function names
- Minimal external dependencies
- Comprehensive error handling
- Thread-safe concurrent access

### Release Checklist
1. Run all tests
2. Update version in README
3. Build binary and Docker image
4. Test on multiple platforms
5. Update CHANGELOG
6. Tag release