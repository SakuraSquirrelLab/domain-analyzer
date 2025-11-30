# Example Output

## Console Output

```
================================================================================
DOMAIN: example.com
================================================================================

RISK SCORE: 5/100 (confidence: medium)

Risk Reasons:
  - Domain age > 1 year (safe)
  - Minimal DNS records (low risk)

DNS Records:
  A:     93.184.216.34
  AAAA:  2606:2800:220:1:248:1893:25c8:1946
  NS:    a.iana-servers.net., b.iana-servers.net.
  MX:    

WHOIS:
  Registrar:     RESERVED-Internet Assigned Numbers Authority
  Creation Date: 1995-08-14T04:00:00Z
  Expiry Date:   2024-08-13T04:00:00Z

IP Infrastructure:

  IP: 93.184.216.34
    PTR: 93.184.216.34
    ASN: AS15133 - Edgecast Networks, Inc.
    Cert SANs: example.com, www.example.com
    HTTP Title: Example Domain
```

## JSON Output (example.json)

```json
{
  "domain": "example.com",
  "dns": {
    "A": [
      "93.184.216.34"
    ],
    "AAAA": [
      "2606:2800:220:1:248:1893:25c8:1946"
    ],
    "CNAME": [],
    "NS": [
      "a.iana-servers.net.",
      "b.iana-servers.net."
    ],
    "MX": [],
    "TXT": [
      "v=spf1 -all",
      "wgyf8z8cgvm2qmxpnbnldrcltvk4xqfn"
    ],
    "SOA": "a.iana-servers.net."
  },
  "whois": {
    "registrar": "RESERVED-Internet Assigned Numbers Authority",
    "creation_date": "1995-08-14T04:00:00Z",
    "expiry_date": "2024-08-13T04:00:00Z",
    "country": "",
    "org": "Internet Assigned Numbers Authority",
    "private": false,
    "raw": "Domain Name: EXAMPLE.COM\n..."
  },
  "ips": [
    {
      "ip": "93.184.216.34",
      "ptr": "93.184.216.34",
      "asn": {
        "asn": 15133,
        "name": "Edgecast Networks, Inc.",
        "first_seen": null
      },
      "tls_cert_sans": [
        "example.com",
        "www.example.com"
      ],
      "http_title": "Example Domain",
      "http_server": "ECS (sec/97A6)"
    }
  ],
  "graph": {
    "nodes": [
      {
        "id": "example.com",
        "type": "domain",
        "label": "example.com",
        "metadata": {
          "creation_date": "1995-08-14T04:00:00Z"
        }
      },
      {
        "id": "93.184.216.34",
        "type": "ip",
        "label": "93.184.216.34",
        "metadata": {
          "ptr": "93.184.216.34"
        }
      },
      {
        "id": "AS15133",
        "type": "asn",
        "label": "AS15133",
        "metadata": {
          "name": "Edgecast Networks, Inc."
        }
      },
      {
        "id": "www.example.com",
        "type": "domain",
        "label": "www.example.com",
        "metadata": null
      },
      {
        "id": "a.iana-servers.net.",
        "type": "nameserver",
        "label": "a.iana-servers.net.",
        "metadata": null
      },
      {
        "id": "b.iana-servers.net.",
        "type": "nameserver",
        "label": "b.iana-servers.net.",
        "metadata": null
      }
    ],
    "edges": [
      {
        "from": "example.com",
        "to": "93.184.216.34",
        "label": "resolves_to"
      },
      {
        "from": "93.184.216.34",
        "to": "AS15133",
        "label": "origin_asn"
      },
      {
        "from": "93.184.216.34",
        "to": "www.example.com",
        "label": "cert_san"
      },
      {
        "from": "example.com",
        "to": "a.iana-servers.net.",
        "label": "nameserver"
      },
      {
        "from": "example.com",
        "to": "b.iana-servers.net.",
        "label": "nameserver"
      }
    ]
  },
  "risk_score": 5,
  "risk_reasons": [
    "Domain age > 1 year (safe)",
    "Minimal DNS records (low risk)"
  ],
  "confidence": "medium",
  "timestamp": "2024-01-15T10:30:00.123456Z"
}
```

## DOT Graph Output (graph.dot)

```dot
digraph DomainInfrastructure {
  rankdir=LR;
  node [shape=box];
  n0 [label="example.com" shape=ellipse color=blue];
  n1 [label="93.184.216.34" shape=box color=green];
  n0 -> n1 [label="A/AAAA"];
  n2 [label="AS15133\nEdgecast Networks, Inc." shape=diamond color=red];
  n1 -> n2 [label="origin"];
  n3 [label="www.example.com" shape=ellipse color=orange];
  n1 -> n3 [label="SAN" style=dashed];
  n4 [label="a.iana-servers.net." shape=hexagon color=purple];
  n0 -> n4 [label="NS"];
  n5 [label="b.iana-servers.net." shape=hexagon color=purple];
  n0 -> n5 [label="NS"];
}
```

## High-Risk Domain Example

```
================================================================================
DOMAIN: suspicious-example.xyz
================================================================================

RISK SCORE: 75/100 (confidence: high)

Risk Reasons:
  - Domain age < 90 days (high risk)
  - Cheap/disposable TLD (moderate risk)
  - Private/redacted WHOIS (low risk)
  - Shared hosting: >= 10 cert SANs (moderate risk)
  - Minimal infrastructure diversity (low risk)
  - Black flag: new domain + cheap TLD + private WHOIS (critical risk)

DNS Records:
  A:     192.0.2.1
  AAAA:  
  NS:    ns1.cheap-dns.com., ns2.cheap-dns.com.
  MX:    

WHOIS:
  Registrar:     Namecheap Inc.
  Creation Date: 2024-01-01T12:00:00Z
  Expiry Date:   2025-01-01T12:00:00Z

IP Infrastructure:

  IP: 192.0.2.1
    PTR: shared-hosting-123.provider.com
    ASN: AS12345 - Budget Hosting Inc.
    Cert SANs: suspicious-example.xyz, site1.com, site2.net, ... (15 total)
    HTTP Title: Coming Soon
```