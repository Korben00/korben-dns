#!/usr/bin/env python3
"""Keep client RPZ rules out of recursive nameserver dependency lookups.

The local positive-only authority and production policy compiler are shared
with filter_policy_matrix.py. No public DNS, system DNS, routes, or trust
settings are changed. The baseline intentionally strips the policy tags to
reproduce the original SERVFAIL before testing the production configuration.
"""
import argparse
import json
from pathlib import Path
import struct
import tempfile
import time

import filter_policy_matrix as matrix

NS = 'ns.' + matrix.ZONE
ZONE = 'dependencies.example'
NAME = 'www.' + ZONE
OriginalAuthority = matrix.Authority


class DependencyAuthority(OriginalAuthority):
    def answer(self, query):
        reply = super().answer(query)
        name = matrix.encode_name(NS)
        if query[12:12 + len(name)] == name:
            kind = struct.unpack('!H', query[12 + len(name):14 + len(name)])[0]
            if kind == 1:
                return reply[:-4] + b'\x7f\x00\x00\x01'
            if kind == 28:
                end = 16 + len(name)
                return query[:2] + struct.pack('!HHHHH', 0x8580, 1, 0, 0, 0) + query[12:end]
        return reply


class DependencyLab(matrix.Lab):
    def apply(self, compiled, restart=True):
        compiled = dict(compiled)
        # Resolve the stub host through the first local fixture's authority,
        # exercising an actual iterator A/AAAA dependency rather than glue.
        compiled['config'] += f'''server:
    domain-insecure: "{ZONE}"
stub-zone:
    name: "{ZONE}."
    stub-host: {NS}@{self.authority.port}
    stub-prime: no
    stub-first: no
'''
        super().apply(compiled, restart=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--driver', type=Path, required=True)
    parser.add_argument('--engine', type=Path, required=True)
    parser.add_argument('--evidence', type=Path, required=True)
    args = parser.parse_args()
    matrix.Authority = DependencyAuthority
    results = []
    began = time.monotonic()
    with tempfile.TemporaryDirectory(prefix='kd-dependency-') as folder:
        lab = DependencyLab(args, Path(folder))
        try:
            def compiled(block=(), allow=()):
                return lab.render({'personal': [('exact', n) for n in block], 'allow': list(allow)}, [NS, NAME])

            policy = compiled([NS])
            old = dict(policy)
            old['config'] = '\n'.join(line for line in old['config'].split('\n') if not line.strip().startswith('tags:'))
            lab.apply(old)
            assert lab.query(NAME) == 2, 'The untagged baseline must reproduce SERVFAIL'
            assert lab.query(NS) == 3
            results.append({'case': 'untagged-nameserver-policy-reproduces-servfail', 'passed': True})

            for label, make_policy, expected_name, expected_ns in [
                ('nameserver-client-block-preserves-recursion', lambda: compiled([NS]), 0, 3),
                ('explicit-domain-client-block-is-enforced', lambda: compiled([NS, NAME]), 3, 3),
                ('user-allow-overrides-domain-block', lambda: compiled([NS, NAME], [NAME]), 0, 3),
                ('filter-disabled-removes-client-block', lambda: lab.render({'enabled': False, 'personal': [('exact', NS)]}, [NS, NAME]), 0, 0),
            ]:
                lab.apply(make_policy())
                # A denied client lookup must not poison the address cache
                # subsequently used by an internal nameserver lookup.
                assert lab.query(NS) == expected_ns, (label, 'client-nameserver-first', lab.tail())
                for kind in [1, 28, 16, 65]:
                    for transport in ['udp4', 'udp6', 'tcp4', 'tcp6', 'doh-get', 'doh-post']:
                        assert lab.query(NAME, kind, transport) == expected_name, (label, kind, transport, NAME, lab.tail())
                        assert lab.query(NS, kind, transport) == expected_ns, (label, kind, transport, NS, lab.tail())
                results.append({'case': label, 'passed': True, 'types': 4, 'transports': 6, 'checks': 49})
                print('PASS', label, flush=True)
        finally:
            lab.close()
    report = {'status': 'passed', 'engine_sha256': lab.engine_sha256, 'driver_sha256': lab.driver_sha256, 'cases': results, 'queries': lab.queries, 'seconds': round(time.monotonic() - began, 2), 'scope': 'Production policy compiler, real isolated Unbound and local authoritative dependency fixture; no system DNS or trust changes'}
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    args.evidence.write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
