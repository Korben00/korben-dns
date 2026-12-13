# KORBEN DNS changes to Unbound

## Client policy correction

`worker-rpz-client-info-all-types.patch` is a KORBEN DNS modification for the
verified Unbound 1.26.2 source. It is not part of the upstream release. Unbound
keeps its upstream copyright notices and BSD license.

Unbound 1.26.2 creates client information for A, AAAA and ANY requests when RPZ
is enabled. Tagged RPZ rules therefore see no client tag while following a
CNAME for other query types, including TXT and HTTPS. A blocked CNAME target
can be returned for those types even though a direct request for that target
is blocked.

The correction creates client information for every incoming query type when
RPZ is enabled. The original address-type optimization remains for response-IP
policies without RPZ. Iterator and validator dependency queries still receive
no client information; this avoids applying client filters to the resolver's
own nameserver-address and DNSSEC lookups. Mesh state comparison distinguishes
tagged clients from dependency queries with no client information.

This is used with the generated client-only RPZ tag. The tag is assigned only
to the existing explicitly allowed loopback and optional LAN client ranges.
All four policy zones keep their existing order and tag. Neither this patch
nor the tag opens additional listener addresses or allowed network ranges.

## Exact source identity

The upstream detached signature must be verified before applying this patch.
Source and patch hashes must be part of the build provenance and reuse key.

| Input | SHA-256 |
| --- | --- |
| `unbound-1.26.2.tar.gz` | `d8ee7aa6bbb3ff1be7d9e57637d0d0ec2f18273a8efff1a0afe2c665858b96f7` |
| Upstream `daemon/worker.c` | `dfae24317133d5c4544cf24842fd634135596ddfbcb9d32eabf2939235ca3a30` |
| Patched `daemon/worker.c` | `526b39b45689d7313a5c182e010981f5577cc16e4c428ff27ad99647d0f4e5d6` |

Apply from the extracted source root with `patch -p1 --fuzz=0`. A changed input,
failed hunk or unexpected output hash must stop the build. Updating Unbound
requires reviewing this change against the new release before reusing it.

## Regression requirements

The complete filter matrix must pass against the rebuilt bundled engine,
including cold and warm CNAME targets for A, AAAA, TXT and HTTPS over IPv4,
IPv6, TCP, UDP and the internal DoH test endpoint. The recursive-dependency
fixture must also show that filtering a nameserver hostname still blocks an
explicit client question for that name while allowing unrelated domains that
depend on it to resolve. Keep the manual exception and private-domain
precedence checks and the cache/in-flight update cases.

Passing source patch checks alone does not establish those runtime results.

## Encrypted local relay transport

The two `outnet-kdr2-transport` patches add a startup-only transport for
iterative DNS. The normal Unbound iterator, cache, authoritative server
selection, response policy and DNSSEC validator remain in place. Unbound
connects only to the companion bridge on `127.0.0.1` while this mode is
enabled. It neither sends UDP directly nor uses the ordinary outgoing
TCP connection to the authority. Raw outbound zone-update sockets are
also refused. Local zone files, including the verified local root and
RPZ files, still work.

The KORBEN DNS supervisor sets both `KORBEN_RELAY_PORT` and
`KORBEN_RELAY_TOKEN` for its Unbound child. Invalid or incomplete
settings fail startup. The session token is 32 random bytes encoded as
64 hex digits; it is not the remote relay credential. The token is not
sent over the local socket. Separate AES-256-GCM keys are derived with
HMAC-SHA256 using the ASCII labels `KDR2 request` and `KDR2 response`.

The local protocol uses a big-endian two-byte length before each frame:

- Request: authenticated header `KDR2` followed by a 12-byte random
  nonce, then ciphertext and 16-byte tag. Plaintext is family byte
  (4 or 6), the corresponding binary authority IP and DNS wire bytes.
  The original destination port must be 53. The header is GCM AAD.
- Reply: authenticated header `KDS2`, a fresh 12-byte response nonce,
  the original 12-byte request nonce, and encrypted DNS wire bytes with
  a 16-byte tag. The whole header is GCM AAD. The response must match
  the pending DNS ID and request nonce. The wire message is bounded to
  65,491 bytes by the local frame length.

Frames are rejected on authentication failure, replay against another
pending query, invalid destination or incompatible forwarding options.
The bridge sees only query traffic intended for the public recursive
path; Unbound strips opaque outgoing EDNS options in this mode. This
does not defend against a process with access to the supervisor or
Unbound's process environment. Normal direct transport is unchanged
when the two variables are absent.

The upstream detached signature must be verified before these patches
are applied. The manifest binds the exact patch, input and output hashes.
A runtime that lacks either patch must be rebuilt before packaging.

## Inherited loopback listening sockets

`listen-inherited-fds-c.patch` allows Unbound on POSIX platforms (guarded by
`#ifndef USE_WINSOCK`) to adopt pre-bound listening sockets passed by the
KORBEN DNS supervisor via the `KORBEN_INHERITED_FDS` environment variable
(comma-separated list of up to 8 numeric file descriptors, each `>= 3`).

In `create_udp_sock` (only when `listen != 0`) and `create_tcp_accept_sock`,
each candidate descriptor is verified with `getsockopt(SO_TYPE)` and
`getsockname()` for an exact `(family, socktype, address, port)` match. On a
match, Unbound duplicates the descriptor with `F_DUPFD_CLOEXEC` (or `dup()` +
`FD_CLOEXEC`), marks the inherited descriptor `FD_CLOEXEC`, and skips
`socket()`, `IPV6_V6ONLY`, `bind()` and `listen()`. Any listener not present in
`KORBEN_INHERITED_FDS` (such as LAN interfaces, DoH port 8443, or runs without
the variable) falls back to the standard Unbound path unchanged.

| Input | SHA-256 |
| --- | --- |
| Upstream `services/listen_dnsport.c` | `9e868f863f82c8a23aac9a3a8fc46df6dfd92f6a6b343724d7f6f879167d3d72` |
| Patched `services/listen_dnsport.c` | `5b4ddd107848d4d9f3ebc94bfbad8d287342a9f11d28ef0e93337cfe56bd9dcc` |
| `listen-inherited-fds-c.patch` | `152dbdcab44be0317e5758de979ef523e2746285c0d40cf88eeb858be13bff17` |
