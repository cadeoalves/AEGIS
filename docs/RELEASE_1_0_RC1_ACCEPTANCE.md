# AEGIS v1.0.0-rc.1 acceptance evidence

- Local Rust: 125 passing tests; frontend typecheck/build and six locales passed.
- GitHub Actions CI passed on public source commit 20f9dc9.
- Obscura 0.3.0 authenticated browser navigation: 69/69 menu routes rendered; zero reported JavaScript exceptions; no matched HTTP error text. Navigation smoke test, not full CRUD proof.
- QA native offline AGP installation: same candidate binary set signed by laboratory root; runtime, frontend and installed version 1.0.0-rc.1 consistent.
- Real Linux kernel in disposable network namespaces: IPv4 and IPv6 TCP allow/deny, invalid rule rejection, unrelated table preservation, transaction apply/confirm/timed rollback/manual rollback/persistence/lock contention passed.
- Isolated DHCP client: lease and gateway reachability, 3/3 packets; no external WAN route on QA.
- Public ISO and AGP SHA-256 verified against GitHub asset digests; public AGP downloaded anonymously and hash matched. ISO HTTP 200 and declared size match.
- ISO boot reached interactive language selection; complete disk installation not proven.
- 72-hour soak explicitly waived by owner, not passed. Physical HA, physical 802.1X, signed Windows/macOS clients, online appliance upgrade, Debian/kernel upgrade with reboot and full WAN traffic remain unverified for this exact candidate.

Experimental prerelease. Stable channel unchanged. No production certification.
