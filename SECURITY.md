# Security Policy

## Scope & Defensive Posture
NetPulse UXI is a **defensive network troubleshooting and digital experience monitoring** platform.
- Raw DHCP DORA probes send `DHCPDISCOVER` with an ephemeral locally-administered MAC (`02:6e:70:...`) and never send `DHCPREQUEST`, ensuring host leases are never disrupted.
- LAN discovery performs lightweight neighbor/port visibility for troubleshooting and detects ARP spoofing, Rogue DHCP, and Evil Twin APs without any offensive or exploitation capabilities.

## Reporting a Vulnerability
Please report security issues privately via GitHub Security Advisories instead of opening a public issue.
