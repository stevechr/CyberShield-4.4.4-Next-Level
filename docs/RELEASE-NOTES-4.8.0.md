# Cybersoft Shield 4.8.0

## Exhaustive port sweep

The desktop VA app has a new **Exhaustive (all 65,535 ports, slow)** profile next to Basic, Deep Web and Advanced:

- Every TCP port from 1 to 65535 is probed, not just the 87 common services.
- Known ports keep their service names, and banner-capable services are still identified.
- The sweep runs in batches and reports live progress: ports probed, total, and open ports found so far.
- A higher worker ceiling is used for this profile, still bounded by the machine's memory budget.
- Expect tens of minutes on a filtered internet host and much less on a LAN host. Duration depends on the target's firewall behaviour, not on artificial delays.

## Visible coverage

Every network scan report now records what was actually done, and the UI and exported HTML/PDF reports show it:

- scan profile, ports probed, open ports
- HTTP probes, pages crawled, parameters tested, active requests
- elapsed seconds

This lets a user judge depth from evidence instead of guessing from the clock.

## Verified in-app updates (from 4.7.0)

- Both desktop apps check for updates at startup once a day or from the update button.
- Updates are SHA-256 verified, never downgraded, and installed through the Windows setup or the platform binary.

## Limits

- A successful TCP connect proves a port is open; filtered and closed ports are not distinguished.
- Exhaustive mode is noisy on the target's firewall and logs. Use it only on systems you are authorized to test.
- The sweep is single-host. For subnets, the separate CIDR discovery remains the right tool.
