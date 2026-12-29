# AEGIS Intelligence — DNS Shield control plane

New installations select the local Explicit Autonomous AI mode; DHCP enablement does not control whether the LAN DNS resolver runs. Existing installations without a persisted mode retain Advisory until changed by an authorized administrator. The mode is persisted separately from provider secrets and loaded by Web Admin and the privileged agent.

- Unbound is authoritative for DNS filtering on native installations; DHCP remains DNS-disabled (port=0).
- The agent reconciles the administrator's DNS policy and analyses real journal queries every 30 seconds. The local multi-signal engine can temporarily contain high-confidence suspicious domains only in authorized autonomous modes. Max 8 new rules per cycle, 128 active rules, TTL 120 seconds; the next reconciliation removes expired or unauthorized rules. Explicit allowlist and built-in infrastructure exclusions take precedence. No raw user queries are sent to external AI by this integration.
- The effective policy is checked with native unbound-checkconf, applied transactionally and restored on failure. Automatic containment is recorded by the agent and exposed to the UI with evidence, expiry and status. Query/policy matches are reported separately from response-confirmed blocks.
- This is not a comprehensive blocklist feed or a full web-content inspection engine. Default ads/tracking coverage is a small curated list, not all trackers or same-origin advertisements. Feed synchronization, external-model DNS decision integration, per-device scope and full end-to-end automation of the other firewall modules require separate validation. The periodic agent currently supports native Unbound installations; legacy dnsmasq-only installations retain manual application. DNS requires the client to use the firewall resolver (encrypted DNS bypass is not solved by this change).
- Temporary rules are reconciled on the next cycle, not by an independent kernel TTL. Agent failure or restart may delay removal. No production certification is implied.

## Verification
- Rust workspace: 130 passed, 0 failed (124 + 3 + 1 + 2), including authorized mode, protected/allowlisted domains, expiry, real ad-domain policy rendering.
- Vue typecheck, production build and six-locale key parity passed.
- Disposable Debian 13 container with actual Unbound: native config validation, NXDOMAIN for A and AAAA on doubleclick.net, google-analytics.com and ads-test.aegis.lab; positive local DNS answer 192.0.2.44 for ok.qa.example.
- Full installed-appliance autonomous cycle, new ISO, public release and production deployment are not yet validated by this change.
