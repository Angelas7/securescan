'use strict';
// Everything that decides "is this target allowed to be scanned?".
// SecureScan fetches URLs that strangers type in, so this file is the SSRF defence.

const net = require('net');
const dns = require('dns').promises;

class ScanError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ScanError';
    this.code = code; // input | blocked | dns | connect | tls | timeout
  }
}

const MAX_INPUT_LENGTH = 2048;

// Only these ports may appear in a scanned URL. Otherwise a user could point the
// scanner at any port (SSH, databases...) of any host and use us as a port prober.
const ALLOWED_URL_PORTS = new Set([80, 443, 8080, 8443]);

// Address ranges that must never be contacted: private networks, loopback,
// link-local (this includes the cloud metadata address 169.254.169.254),
// carrier-grade NAT, multicast, documentation and other reserved space.
const blockList = new net.BlockList();
const BLOCKED_V4 = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
  ['224.0.0.0', 4], ['240.0.0.0', 4],
];
const BLOCKED_V6 = [
  ['::', 128], ['::1', 128], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8],
  ['2001:db8::', 32], ['2001::', 32], ['2002::', 16], ['64:ff9b::', 96], ['100::', 64],
];
BLOCKED_V4.forEach(([addr, bits]) => blockList.addSubnet(addr, bits, 'ipv4'));
BLOCKED_V6.forEach(([addr, bits]) => blockList.addSubnet(addr, bits, 'ipv6'));

function isBlockedIp(ip) {
  ip = String(ip).replace(/%.*$/, ''); // drop an IPv6 zone id such as %eth0
  if (!net.isIP(ip)) return true;      // anything we cannot parse is refused
  const mapped = ip.toLowerCase().match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return blockList.check(mapped[1], 'ipv4');
  return blockList.check(ip, net.isIPv6(ip) ? 'ipv6' : 'ipv4');
}

// Checks one URL object (used for the first URL and for every redirect target).
// "deps" only exists so the automated tests can talk to a local test server.
function checkUrl(u, deps = {}) {
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new ScanError('input', 'Only http:// and https:// addresses can be scanned');
  }
  if (u.username || u.password) {
    throw new ScanError('input', 'Addresses that contain a username or password are not allowed');
  }
  if (!u.hostname) throw new ScanError('input', 'The address has no host name');
  if (u.hostname.length > 253) throw new ScanError('input', 'The host name is too long');
  const allowedPorts = deps.allowedPorts || ALLOWED_URL_PORTS;
  if (u.port && !deps.allowAnyPort && !allowedPorts.has(Number(u.port))) {
    throw new ScanError('input', `Port ${u.port} is not allowed. Use the default port, or one of: ${[...ALLOWED_URL_PORTS].join(', ')}`);
  }
}

// Turns what the user typed into a validated URL object.
function parseTarget(input, deps = {}) {
  if (typeof input !== 'string' || !input.trim()) {
    throw new ScanError('input', 'Enter a website address to scan');
  }
  input = input.trim();
  if (input.length > MAX_INPUT_LENGTH) throw new ScanError('input', 'The address is too long');
  if (/[\s\u0000-\u001f\u007f]/.test(input)) throw new ScanError('input', 'The address contains invalid characters');
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(input) && !/^https?:\/\//i.test(input)) {
    throw new ScanError('input', 'Only http:// and https:// addresses can be scanned');
  }
  let u;
  try {
    u = new URL(/^https?:\/\//i.test(input) ? input : 'https://' + input);
  } catch {
    throw new ScanError('input', 'That is not a valid web address');
  }
  checkUrl(u, deps);
  return u;
}

// Resolves a host name and refuses private/reserved results.
// If a name has several addresses, ALL of them must be public. This blocks the
// trick where a name returns one public and one private address.
// The caller then connects to the returned IP itself (not the name), so the
// address that was checked is the address that is used (no DNS rebinding gap).
async function resolveHost(hostname, deps = {}) {
  const isBlocked = deps.isBlocked || isBlockedIp;
  const lookup = deps.lookup || ((name) => dns.lookup(name, { all: true, verbatim: true }));
  const bare = hostname.replace(/^\[|\]$/g, '');

  let addresses;
  if (net.isIP(bare)) {
    addresses = [{ address: bare, family: net.isIPv6(bare) ? 6 : 4 }];
  } else {
    try {
      addresses = await lookup(bare);
    } catch {
      throw new ScanError('dns', `Could not find "${bare}". Check the spelling of the address.`);
    }
  }
  if (!addresses || !addresses.length) {
    throw new ScanError('dns', `"${bare}" has no IP address`);
  }
  const bad = addresses.find((a) => isBlocked(a.address));
  if (bad) {
    throw new ScanError('blocked', `"${bare}" points to a private or reserved address (${bad.address}). Scanning it is not allowed.`);
  }
  addresses.sort((a, b) => (a.family || 4) - (b.family || 4)); // prefer IPv4
  return addresses[0].address;
}

module.exports = { ScanError, ALLOWED_URL_PORTS, isBlockedIp, checkUrl, parseTarget, resolveHost };
