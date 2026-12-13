# Client filtering and recursive dependencies — 0.8.16

A QNAME block in an untagged Unbound RPZ can also match an internal address
lookup for an authoritative nameserver. The unrelated domain using that
nameserver then returns SERVFAIL, while other domains continue to resolve.
This differs from an explicit client block, which returns NXDOMAIN.

The four generated policies now share a client tag. It is paired with exactly
the existing allow ACLs for loopback and optional LAN clients. Default refuse
ACLs and listener selection are unchanged. Internal iterator and validator
dependency lookups have no client tag.

Unbound 1.26.2 supplies client information only for A, AAAA and ANY requests.
With tags alone, CNAME-target blocks could therefore be bypassed for TXT and
HTTPS. A small local correction supplies that information for every client
query type when RPZ is enabled, while preserving the response-IP-only
optimization and leaving dependency queries untagged. See the reviewed patch
and exact pre/post source hashes in
[`prototypes/shared/unbound-patches`](../prototypes/shared/unbound-patches).
The upstream BSD license and notices are retained.

Both build pipelines verify the upstream detached signature before applying
the patch. Patch identity participates in the portable cache key. Packaging
rejects an old or mismatched engine. Build provenance hashes describe the
compiled inputs before stripping, relocation or signing; the final package
manifest describes the distributed bytes.

## Verification

On the rebuilt macOS engine, the complete local filter matrix passed **1,002
scenarios and 14,393 queries**. A separate recursive-dependency fixture passed
**198 queries**, including the original SERVFAIL baseline, client nameserver
blocks before and after recursive lookup, explicit domain blocks, manual
exceptions and filtering disabled. Tests cover A, AAAA, TXT and HTTPS through
IPv4/IPv6 UDP/TCP and the internal HTTPS fixture. The production interface does
not expose the internal DoH endpoint.

Additional checks passed: 182 native Rust tests, 124 portable core tests,
43 Swift state scenarios and 8 patch identity/cache safety tests. One manual
test in each Rust suite remains deliberately ignored. These are local and
simulated-network results; they do not establish every mobile carrier or
physical sleep/wake behavior.

The macOS diagnostic now reports fixed A/AAAA/SOA probe results and numeric
extended DNS errors without bypassing DNSSEC. It obtains bounded aggregate
metrics from the controller's existing poll, avoiding a direct unprivileged
access to Unbound's private control socket. Real active, paused, restarted and
filter block/allow cases passed; intentionally invalid child DNSSEC data
returned SERVFAIL with EDE 6 as expected. No additional statistics subprocess
is launched by the diagnostic RPC.

The connection test shows both passes and uses the latest result. A failure
for one domain is described as such. A recent successful health sample can
provide context but never changes the failed domain's result into success.

## Reproduce

Build the private patched engine and the portable test driver first. The two
local policy scripts accept their paths explicitly:

```sh
python3 prototypes/test_unbound_patches.py
evidence=$(mktemp -d)  # private directory, mode 0700
python3 prototypes/korben-dns-desktop/tests/filter_policy_matrix.py \
  --driver /path/to/filter-driver --engine /path/to/engine \
  --full --evidence "$evidence/filter-matrix.json"
python3 prototypes/korben-dns-desktop/tests/filter_dependency_regression.py \
  --driver /path/to/filter-driver --engine /path/to/engine \
  --evidence "$evidence/filter-dependencies.json"
```

The fixtures use private high ports and local authorities. They do not change
the host's DNS settings, routes, certificates or installed service.
