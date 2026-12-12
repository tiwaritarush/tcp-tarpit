# TCP Tarpit

A small Linux TCP tarpit for common scanned ports.

It uses `iptables` and `NFQUEUE` to catch incoming TCP connections, classifies
sources that touch several trap ports in a short window, and slows those
connections by sending banner bytes very slowly.

## What changed

- One timer loop now owns delayed work. A deadline lives on the connection itself, so removing an expired connection also cancels its pending work.
- SQLite records finish on release, expiry or shutdown. The next startup marks unfinished records from an interrupted run.
- The detector keeps only the latest timestamp per source and port. At capacity it evicts the least recently active source.
- The stop helper verifies the instance file before signalling. Cleanup removes only the rules added by the current process.

[Offline benchmark and raw measurements](benchmarks/RESULTS.md) Â· [Original demonstration](demo/tcp-tarpit-demo.mp4)

In 100 simulated batches of 512 states, the revised handler left no stale entries after expiry. On a separate 50,000-event replay the detector took 23.2% less time with identical classification decisions. These are offline measurements of resource management and classification.

## Why I Built It

I wanted a small project for experimenting with packet handling, fake service
banners, and basic scanner detection. It is meant for lab use on a machine I
control.

## Features

- Trap ports for common services like SSH, HTTP, MySQL, RDP, and VNC.
- Simple per-IP scanner detection based on distinct ports hit within ten seconds.
- Crafted TCP replies with fake service banners.
- Slow byte-by-byte banner sending for sources classified as scanners.
- SQLite connection history and counters.
- Terminal dashboard and optional Flask web dashboard.
- Cleanup of the `iptables` rules it installs.

## Installation

This is Linux-only. It needs root access, `iptables`, NFQUEUE support, and raw packets.

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-dev build-essential \
  libnetfilter-queue-dev iptables nmap netcat-openbsd curl

python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
sudo modprobe nfnetlink_queue
```

## Usage

Start the tarpit:

```bash
sudo .venv/bin/python main.py
```

Or use the helper script:

```bash
sudo bash run.sh
```

The terminal dashboard starts by default. The web dashboard listens on `http://127.0.0.1:5000` (pass `--web-host 0.0.0.0` to expose it on the LAN).

Stop it with `Ctrl+C`, or from another shell:

```bash
sudo bash stop.sh
```

## Demo

A short clip showing the tarpit project in operation is included here:

[Watch the TCP tarpit demo](demo/tcp-tarpit-demo.mp4)

The clip is a quick project demonstration rather than a benchmark or a security validation report. Run the software only in a Linux lab environment that you control.

Run the complete offline suite in a Python virtual environment on Linux or Windows. Only the Linux instance-lock test requires a POSIX platform.

    python -m pip install -r requirements-test.txt
    python -m pytest -q

The following original scripts also run individually:

```bash
python3 tests/test_normal_user.py
python3 tests/test_scanner.py
python3 tests/test_database.py
python3 tests/test_safety.py
```

Network tests need a separate scanner host:

```bash
bash tests/test_netcat.sh TARGET_IP
bash tests/test_curl.sh TARGET_IP
bash tests/test_nmap.sh TARGET_IP
```

## Configuration

Command-line options:

```bash
sudo .venv/bin/python main.py --no-web
sudo .venv/bin/python main.py --no-dashboard
sudo .venv/bin/python main.py --web-host 127.0.0.1 --web-port 5000
sudo .venv/bin/python main.py --data-dir /var/lib/tcp-tarpit
```

The default trap ports and timing values are in `config.py`.

## Known Limitations

- Live operation requires Linux with NFQUEUE support. Offline tests do not verify kernel support.
- IPv4 TCP only, so on dual-stack hosts scans over IPv6 walk straight past it.
- Only full-connect scans get stuck. SYN-only scanners just get one SYN-ACK each and move on.
- Do not run real services on the trap ports.
- This is a lab project, not a replacement for a firewall or IDS. Run it on an isolated box you control.
- The shared timer serializes scheduled sends. A slow send or SQLite commit can delay other work.
- Connection history persists on disk and has no automatic retention policy.
- A forced exit can leave firewall rules behind. Recovery of SQLite rows does not repair the host firewall.

## License

MIT, see LICENSE.
