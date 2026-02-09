# wp-core-recon
A basic, non-invasive WordPress recon script

## Description

# WordPress Async Passive Enumerator

An **unauthenticated, read-only, passive enumeration tool** for modern WordPress sites.
Designed for **security assessment, reconnaissance, and compliance validation** without exploitation or intrusive behavior.

## Features

* **Async architecture** ('asyncio' + 'httpx')
* **Rate-limit & exponential backoff handling**
* **Public user enumeration** (where WordPress permits)
* **Passive plugin & theme fingerprinting**
  * REST API namespaces
  * Generator metadata
  * HTTP response headers
* **Passive asset fingerprinting**
  * CSS / JS discovery
  * Version query parameters
  * SHA-256 content hashes
* **WordPress core version identification**
  * REST API generator
  * Asset version correlation

All operations are **unauthenticated**, **read-only**, and **non-exploitative**.

## Prerequisites

This script uses the following modules:

* annotations (future)
* asyncio
* hashlib
* re
* sys
* typing
* urllib.parse
* httpx

## Example Usage:

```bash
# python wp-core-recon.py https://example.com/
```

Output is printed to stdout and includes:

* Exposed users (if allowed)
* Identifying HTTP headers
* Inferred plugins and themes
* WordPress core version (if disclosed)
* Asset fingerprints (URL, version, SHA-256 hash)

## What This Tool Does *Not* Do

* No authentication
* No admin or XML-RPC access
* No directory brute forcing
* No vulnerability exploitation
* No aggressive crawling

This tool respects modern WordPress security boundaries by design.

## Use Cases

* Passive reconnaissance
* Security posture validation
* Change detection (asset hash drift)
* Supply-chain / SBOM enrichment
* Pre-audit intelligence gathering

## Legal & Ethical Notice

Use only against systems you **own**, **operate**, or have **explicit authorization** to test. The author(s) assume no responsibility for misuse.

## Roadmap Ideas (Optional Extensions)

* JSON / SARIF output
* CVE correlation (WPScan / NVD)
* Signature database integration
* Authenticated audit mode (Application Passwords)
* Packaging as a reusable Python library

## License

This tool is released under the Apache 2.0 license. See the LICENSE file in this repo for details.

## Built With

* [Python](https://www.python.org) designed by Guido van Rossum

## Author

**Rick Pelletier**
