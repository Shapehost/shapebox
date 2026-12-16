#!/usr/bin/env python3
"""Scoped restricted IPv4 egress for the trusted, isolated M0 outer VM.

Import RestrictedNetwork; run --self-test for non-mutating policy tests.
"""
from lab_identity import require_lab
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys

GUEST_NET = ipaddress.ip_network('10.250.0.0/30')
TRANSIT_NET = ipaddress.ip_network('10.251.0.0/30')
DENIED = tuple(ipaddress.ip_network(p) for p in (
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
    '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24',
    '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16',
    '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24',
    '224.0.0.0/4', '240.0.0.0/4',
))


def command(*args, data=None):
    result = subprocess.run(args, input=data, text=True, capture_output=True, timeout=15)
    if result.returncode:
        raise RuntimeError(f"Command {args!r} failed ({result.returncode}): {result.stderr[-4096:]}")
    return result.stdout


def allowed_destination(address, protocol, port):
    """Policy oracle for local tests, not a substitute for live nft verification."""
    ip = ipaddress.ip_address(address)
    if ip.version != 4 or any(ip in network for network in DENIED):
        return False
    return (protocol == 'tcp' and port in (80, 443)) or (
        str(ip) == '1.1.1.1' and protocol in ('udp', 'tcp') and port == 53)


def validate_routes(routes):
    for route in routes:
        dest = route.get('dst', 'default')
        if dest == 'default':
            continue
        network = ipaddress.ip_network(dest, strict=False)
        if network.version == 4 and network.prefixlen and any(
                network.overlaps(target) for target in (GUEST_NET, TRANSIT_NET)):
            raise RuntimeError('Existing route overlaps lab subnet: ' + dest)


class RestrictedNetwork:
    guest_ip = '10.250.0.2'
    gateway = '10.250.0.1'
    prefix = 30

    def __init__(self, run_id, lock_file):
        if not re.fullmatch(r'm0-[a-z0-9]{1,32}', run_id):
            raise ValueError('Invalid lab run ID')
        suffix = hashlib.sha256(run_id.encode()).hexdigest()[:10]
        self.namespace = 'acm0-' + suffix
        self.namespace_name = self.namespace
        self.namespace_path = '/run/netns/' + self.namespace
        self.tap_name = 'tap0'
        self.outer_veth = 'aco' + suffix
        self.inner_veth = 'aci' + suffix
        self.table = 'acm0_' + suffix
        self.lock_file = lock_file
        self.uplink = None
        self.forward_before = None
        self.created_namespace = False
        self.created_link = False
        self.created_table = False
        self._pending_creation = None
        self.route_added = False
        self.prepared = False

    @property
    def creation_uncertain(self):
        return self._pending_creation is not None

    def _ns(self, *args, data=None):
        return command('ip', 'netns', 'exec', self.namespace, *args, data=data)

    def _preflight(self):
        require_lab()
        lock_path = Path('/var/lib/agents-cloud/boot-smoke.lock')
        stat = os.fstat(self.lock_file.fileno())
        expected = lock_path.stat()
        if (stat.st_dev, stat.st_ino) != (expected.st_dev, expected.st_ino):
            raise RuntimeError('Wrong harness lock descriptor')
        fcntl.flock(self.lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        validate_routes(json.loads(command('ip', '-j', '-4', 'route', 'show', 'table', 'all')))
        for interface in json.loads(command('ip', '-j', 'address', 'show')):
            if interface['ifname'] in (self.outer_veth, self.inner_veth):
                raise RuntimeError('Lab interface name already exists')
            for addr in interface.get('addr_info', []):
                if addr.get('family') == 'inet':
                    validate_routes([{'dst': addr['local'] + '/' + str(addr['prefixlen'])}])
        if Path(self.namespace_path).exists():
            raise RuntimeError('Lab namespace already exists')
        rules = json.loads(command('nft', '-j', 'list', 'ruleset')).get('nftables', [])
        forward = set()
        for item in rules:
            table = item.get('table', {})
            if table.get('name') == self.table:
                raise RuntimeError('Lab nft table already exists')
            chain = item.get('chain', {})
            if chain.get('hook') == 'forward':
                if chain.get('policy', 'accept') != 'accept':
                    raise RuntimeError('Existing forwarding policy is incompatible; refusing change')
                forward.add((chain['family'], chain['table'], chain['name']))
        for item in rules:
            rule = item.get('rule', {})
            if (rule.get('family'), rule.get('table'), rule.get('chain')) in forward:
                raise RuntimeError('Existing forwarding rules require explicit integration')
        defaults = json.loads(command('ip', '-j', '-4', 'route', 'show', 'default'))
        if len(defaults) != 1 or not defaults[0].get('dev'):
            raise RuntimeError('Expected one unambiguous outer-VM default route')
        self.uplink = defaults[0]['dev']
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', self.uplink):
            raise RuntimeError('Unsupported uplink name')
        self.forward_before = Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()
        if self.forward_before != '1':
            raise RuntimeError('Outer IPv4 forwarding must be explicitly prepared as 1; helper never toggles it')

    def _policy(self, ingress, egress, outer):
        denied = ', '.join(str(n) for n in DENIED)
        # No broad established rule: return packets are interface/source scoped.
        outgoing = f'''iifname "{ingress}" oifname "{egress}" ip saddr {self.guest_ip} jump guest_egress
 iifname "{ingress}" counter name other_drops drop
 oifname "{ingress}" ip daddr {self.guest_ip} ct state established,related accept
 oifname "{ingress}" counter name other_drops drop'''
        policy = 'accept' if outer else 'drop'
        nat = f'''chain nat {{ type nat hook postrouting priority srcnat; policy accept;
 ip saddr {self.guest_ip} oifname "{egress}" masquerade
 }}''' if outer else ''
        return f'''table inet {self.table} {{
 counter private_drops {{ }}
 counter host_drops {{ }}
 counter other_drops {{ }}
 set denied4 {{ type ipv4_addr; flags interval; elements = {{ {denied} }} }}
 chain input_guard {{ type filter hook input priority -20; policy {'accept' if outer else 'drop'};
 iifname "{ingress}" counter name host_drops drop
 }}
 chain guest_egress {{
 ip daddr @denied4 counter name private_drops drop
 ip daddr 1.1.1.1 udp dport 53 accept
 ip daddr 1.1.1.1 tcp dport 53 accept
 meta nfproto ipv4 tcp dport {{ 80, 443 }} accept
 counter name other_drops drop
 }}
 chain forward_guard {{ type filter hook forward priority -20; policy {policy};
 {outgoing}
 }}
 {nat}
}}
'''

    def setup(self):
        if self.prepared or self.creation_uncertain or self.created_namespace or self.created_link or self.created_table:
            raise RuntimeError('Network object cannot be set up twice')
        self._preflight()
        try:
            # A command can lose its acknowledgement after creating an object.
            # Remember the attempt without claiming ownership for cleanup.
            self._pending_creation = 'namespace'
            command('ip', 'netns', 'add', self.namespace)
            self.created_namespace = True
            self._pending_creation = None
            # All guest-facing protection is installed before links are enabled.
            self._ns('nft', '-f', '-', data=self._policy(self.tap_name, self.inner_veth, False))
            self._pending_creation = 'table'
            command('nft', '-f', '-', data=self._policy(self.outer_veth, self.uplink, True))
            self.created_table = True
            self._pending_creation = 'link'
            command('ip', 'link', 'add', self.outer_veth, 'type', 'veth', 'peer', 'name', self.inner_veth)
            self.created_link = True
            self._pending_creation = None
            command('ip', 'link', 'set', self.inner_veth, 'netns', self.namespace)
            command('ip', 'address', 'add', '10.251.0.1/30', 'dev', self.outer_veth)
            self._ns('ip', 'address', 'add', '10.251.0.2/30', 'dev', self.inner_veth)
            self._ns('ip', 'tuntap', 'add', self.tap_name, 'mode', 'tap', 'user', '61000')
            self._ns('ip', 'address', 'add', self.gateway + '/30', 'dev', self.tap_name)
            for interface in (self.inner_veth, self.tap_name):
                self._ns('sysctl', '-q', '-w', f'net.ipv6.conf.{interface}.disable_ipv6=1')
                self._ns('ip', 'link', 'set', interface, 'up')
            self._ns('sysctl', '-q', '-w', 'net.ipv4.ip_forward=1')
            command('ip', 'link', 'set', self.outer_veth, 'up')
            self._ns('ip', 'route', 'add', 'default', 'via', '10.251.0.1', 'dev', self.inner_veth)
            command('ip', 'route', 'add', str(GUEST_NET), 'via', '10.251.0.2', 'dev', self.outer_veth)
            self.route_added = True
            self.prepared = True
            return self
        except BaseException:
            self.cleanup()
            raise

    def counters(self):
        rules = json.loads(self._ns('nft', '-j', 'list', 'table', 'inet', self.table))
        return {item['counter']['name']: item['counter']['packets']
                for item in rules.get('nftables', []) if 'counter' in item}

    def cleanup(self):
        errors = []
        if self.creation_uncertain:
            errors.append(self._pending_creation + ' creation unconfirmed; inspect ownership before cleanup')
        # Disconnect first. Never remove protection from a still-connected lab.
        if self.created_link:
            try:
                command('ip', 'link', 'del', self.outer_veth)
                self.created_link = False
                self.route_added = False  # Kernel removes routes using this device.
            except BaseException as exc:
                errors.append('disconnect: ' + str(exc))
        disconnected = not self.created_link and self._pending_creation != 'link'
        if self.created_namespace and disconnected:
            try:
                command('ip', 'netns', 'del', self.namespace)
                self.created_namespace = False
            except BaseException as exc:
                errors.append('namespace: ' + str(exc))
        if self.created_table and disconnected:
            try:
                command('nft', 'delete', 'table', 'inet', self.table)
                self.created_table = False
            except BaseException as exc:
                errors.append('nft: ' + str(exc))
        if self.forward_before is not None and Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() != self.forward_before:
            errors.append('outer IPv4 forwarding changed concurrently; not overwritten')
        self.prepared = False
        if errors:
            raise RuntimeError('Network cleanup incomplete: ' + '; '.join(errors))

    def __enter__(self):
        return self.setup()

    def __exit__(self, *_):
        self.cleanup()


def self_test():
    for address in ('10.0.0.1', '169.254.169.254', '127.0.0.1', '192.168.50.141',
                    '100.64.0.1', '224.0.0.1', '255.255.255.255', '::1', '2606:4700:4700::1111'):
        assert not allowed_destination(address, 'tcp', 443), address
    assert allowed_destination('1.1.1.1', 'udp', 53)
    assert allowed_destination('1.1.1.1', 'tcp', 53)
    assert allowed_destination('8.8.8.8', 'tcp', 443)
    assert not allowed_destination('8.8.8.8', 'udp', 53)
    assert not allowed_destination('8.8.8.8', 'tcp', 22)
    validate_routes([{'dst': 'default'}, {'dst': '192.168.122.0/24'}])
    for dest in ('10.0.0.0/8', '10.250.0.0/30', '10.251.0.1/32'):
        try:
            validate_routes([{'dst': dest}])
        except RuntimeError:
            pass
        else:
            raise AssertionError('Overlap accepted: ' + dest)
    print('PASS non-mutating destination policy and route-overlap checks')


if __name__ == '__main__':
    if sys.argv[1:] != ['--self-test']:
        raise SystemExit('Import RestrictedNetwork from the harness, or pass --self-test')
    self_test()
