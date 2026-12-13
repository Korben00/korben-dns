# Partial network failures and explicit encrypted DNS

Successful health probes establish that their paths work. They cannot prove
that every other authoritative server is reachable. KORBEN DNS keeps these
observations separate from the result of a particular domain's connection
test. A SERVFAIL is not in itself proof of interception, DNSSEC corruption,
filtering or an unavailable resolver process.

The automatic macOS fallback still requires its measured general failure
conditions. A selected provider can therefore remain on standby when only a
subset of domains fails. Broadening that trigger to every SERVFAIL would be
incorrect: intentional filtering and DNSSEC validation failures must retain
their meaning.

The explicit **Use this DNS now** option lets the owner request the selected
encrypted provider without waiting for a general outage. It is off by default,
requires a selected provider, and disappears when that provider is removed.
No other provider is tried. The setting is omitted from serialized preferences
at its default so older strict parsers can still read them. Before downgrading,
turn this setting off and remove any options unsupported by the older version.

Public names are then delegated over authenticated TLS. Unbound keeps local
DNSSEC validation, RPZ filters and private zones. The interface distinguishes
the saved request, applied forwarding, pending verification and actual healthy
path. Disabling the option restores automatic decisions with the existing
verified return-to-direct trial. It does not promise that direct access is
usable on the current network.

Failure of an explicit provider attempt preserves direct local resolution
rather than initiating a new handover to the network's resolver. The same
chosen provider is retried with a bounded delay. Automatic global-outage
handover behavior is unchanged.

Applying a forward is distinct from verifying a response. The explicit attempt
has a 20-second verification window; a missing healthy result returns it to
direct mode, followed by 60-, 120- and 300-second retry delays for that provider.
The window is reset on a route change. An in-flight trial cannot override an
explicit stop, a changed provider or a return to automatic selection.

## Evidence limits

An isolated signed-authority fixture reproduced a partial-path failure while
four independent health domains still validated. With both target nameservers
temporarily unavailable, Unbound briefly returned fast SERVFAIL responses
after the network recovered because its infrastructure backoff was still in
effect. It resumed naturally after that delay in the measured case. One dead
address with another working nameserver did not reproduce the outage.

A deliberately invalid DNSSEC child zone also produced fast SERVFAIL while
the other probes passed. Cache cleanup did not make the invalid signatures
valid. Neither response speed nor aggregate SERVFAIL counters authorize a
DNSSEC bypass or establish which network equipment caused a failure.

These observations do not establish that a carrier, VPN, eSIM, remote server
or cached state caused any particular incident. The extended diagnostic
records the app's fixed public test name, numeric DNS errors and current
configuration without enabling browsing-history logs.

## Transition-cache and test-result regression

A controlled DNSKEY failure reproduced a real transition defect: after the
selected TLS resolver was installed, negative-cache cleanup could leave bogus
RRsets which continued to produce SERVFAIL. Transition cleanup now also drops
bogus cached data. Valid authenticated positive entries remain cached; newly
fetched data still requires validation and an actually invalid signed zone
continues to fail. This test does not establish that an incident with a zero
bogus-answer counter has the same cause.

Connection-test results are observations of a particular controller, engine
generation and resolution path. A later working health check is not proof
that a previously failing domain has recovered. Test receipts retain their
timestamps and become historical when their context changes. Transition
events and engine generations are recorded without domain names or provider
addresses so that cumulative counters can be placed in their actual context.

A separate interface race was reproduced with a delayed controller inspection:
an old preference snapshot could arrive after a successful save, replace the
visible choice and be sent back during the next edit. Saves now invalidate
older inspections, whose completion checks the operation revision again.
This prevents a saved explicit-provider choice from being silently replaced
by an earlier automatic-mode snapshot.

Local domain diagnostics cover both loopback addresses announced to macOS,
using UDP and TCP for A, AAAA and SOA within one parallel three-second budget.
An IPv4-only success is not evidence that the system's IPv6 or TCP path works.
