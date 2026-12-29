# CUPS Honeypot

## Overview

This project implements a honeypot for capturing attempted exploitations of vulnerabilities in the CUPS (Common UNIX Printing System). Specifically, it is designed to monitor for exploitation attempts related to **CVE-2024-47177**. This vulnerability allows remote command execution through the `FoomaticRIPCommandLine` parameter in PPD files. If a malicious value is passed to this parameter, it can be executed as a user-controlled command, potentially leading to severe security breaches.

### CUPS and CVE-2024-47177

CUPS is a standards-based, open-source printing system used widely across various UNIX-like operating systems. The `cups-filters` package provides essential backends, filters, and utilities for CUPS 2.x on non-Mac OS systems. The critical flaw exploited in CVE-2024-47177 is the improper handling of the `FoomaticRIPCommandLine`, which can be leveraged in conjunction with other logic bugs, such as those described in **CVE-2024-47176**, to execute arbitrary commands on the host system.

This honeypot answers print requests like a CUPS server with one queue, records them, and raises an alert when an attribute of a request carries a PPD command line, as `printer-privacy-policy-uri` does in the published attack.

### Special Note

This project is inspired by the initial disclosure by [EvilSocket](https://www.evilsocket.net/2024/09/26/Attacking-UNIX-systems-via-CUPS-Part-I/), which highlights the security risks associated with CUPS and provides a comprehensive overview of the exploitation techniques involved.

## Features

- **Decoy queue in the real CUPS scheduler**: at the first start CUPSpot invents a printer (model, matching driver from `lpinfo -m`, location, queue name and USB device address with a serial number) and adds it to the local CUPS. The queue is remembered in `cupspot_queue.json` and reused at the next start; `--new-queue` replaces it. Queues named `Printer_XXXXXXXX` on `/dev/null`, which earlier versions left behind at every start, are removed.
- **A listener that answers like CUPS**: HTTP/1.1 and IPP on TCP 12345 (or `--port`), as a CUPS server with that queue and with its web interface switched off. Printer attributes, the PPD file, the driver list and the static pages are read once from the CUPS on the same host at start-up. Jobs are accepted, appear in the job list for a while and are thrown away. Administrative operations get the "Upgrade Required" answer that CUPS gives.
- **Exploit detection**: the attributes of every request are parsed and searched for `FoomaticRIPCommandLine` and injected PPD filter lines. A hit is printed as `[ALERT]` and written to `honeypot_exploit.log`.
- **Request log** (optional): `--requests FILE` writes one JSON record per request with the source, headers, IPP operation and attributes. The file is rotated at 10 MB, five old files are kept.

Nothing a client sends is printed, run or passed on to CUPS. The listener serves at most 100 connections at once and 20 from one address, closes idle ones after 60 seconds, refuses bodies over 64 MB and remembers at most 500 jobs, in memory only.

## Requirements

- Linux with CUPS (tested on Debian 12 with CUPS 2.4.2 and Python 3.11)
- [pycups](https://pypi.org/project/pycups/), which needs a C compiler and the CUPS and Python headers to install
- The right to add a printer: root, or a user in the `lpadmin` group

## Installation

- Download and run the install.sh file:

   ```bash
   curl -sSL https://raw.githubusercontent.com/referefref/cupspot-2024-47177/refs/heads/main/install.sh | bash
   ```
## Usage

```bash
python3 cupspot.py <LOCAL_HOST> [options]
#<LOCAL_HOST>: The local address where the honeypot will listen for incoming print requests (0.0.0.0 for all).
```

| Option | Default | Meaning |
|---|---|---|
| `--port PORT` | `12345` | Listener port. CUPS itself uses 631, see below. |
| `--state FILE` | `cupspot_queue.json` | File that remembers the decoy queue and the next job number |
| `--new-queue` | off | Replace the remembered queue with a new one |
| `--requests FILE` | off | Write one JSON record per request to `FILE` |

Run it on all addresses:

```bash
python3 cupspot.py 0.0.0.0 --requests requests.jsonl
```

To use the port scanners look at, remove the `Listen localhost:631` line from `/etc/cups/cupsd.conf` so that CUPS only uses its local socket, restart CUPS and start CUPSpot with `--port 631` (as root or with `CAP_NET_BIND_SERVICE`).

## Limits

- In the 2024 attack a vulnerable cups-browsed connects *out* to the attacker, so that attack does not pass through this listener. CUPSpot sees scanners, print clients and tools that send the same attributes to a print server.
- CUPS normally offers TLS on its port. CUPSpot resets TLS connections, as a CUPS server does that has no certificate and may not create one.
- The web interface is always shown as switched off.

## Tests

```bash
python3 -m unittest discover tests
```

## Changes

**1.1.0** (December 2026)
- The exploit check parses the request instead of failing with a `TypeError`, so alerts are written.
- Requests get CUPS answers over HTTP/1.1; before, every POST got an empty `HTTP/1.0 200` and GET a Python error page.
- Requests without a `Content-Length` are answered, chunked bodies are read, connections are served in parallel with limits.
- Plausible queue name, device and location; one queue that is kept across restarts.
- `lpinfo` drivers that query printers on the network are no longer chosen.
- New options `--port`, `--state`, `--new-queue` and `--requests`.
- The optional `TARGET_HOST` argument is gone: CUPSpot only listens and no longer sends a browsing packet to another host.
