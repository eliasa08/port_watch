# 🛡️ port_watch

A small CLI tool that scans for open ports. I built it to learn Rust and to
have something of my own instead of just using nmap.

It runs on Python, and if you have Rust it builds a fast scanner. The C++
part is for the entropy of the state (optional).

## What it does

- Scans ports on a host or a subnet (CIDR)
- Grabs banners from services (SSH, HTTP, TLS, etc.)
- Does UDP scans too
- Keeps state in JSON and shows what opened/closed
- Has a watch mode for auto-rescan
- Computes Shannon entropy of the state

## What you need

- Python 3.10+
- Optional: Rust (for the fast scanner)
- Optional: g++ (for entropy)

If you don't have Rust/C++, it still works with the Python fallback. Just slower.

## Install

Clone the repo:

    git clone https://github.com/eliasa08/port_watch.git
    cd port_watch

If you want the binaries (optional):

    # Linux/macOS
    rustc -O scan.rs -o scan
    c++ -O2 -std=c++17 entropy.cpp -o entropy

    # Windows
    rustc -O scan.rs -o scan.exe
    g++ -O2 -std=c++17 entropy.cpp -o entropy.exe

## Usage

    python port_watch.py 127.0.0.1
    python port_watch.py 192.168.1.0/24 --ports 22,80,443 --banner
    python port_watch.py example.com --range 1-1024
    python port_watch.py 127.0.0.1 --watch 30

## Flags

    --ports      list of ports (80,443,8000-8010)
    --range      range (1-1024)
    -t           threads (default 64)
    -T           timeout in ms (default 300)
    --banner     grab banners
    --udp        UDP instead of TCP
    -q           quiet
    --json       JSON output
    --no-color   no colors
    --output     write state somewhere else too
    --watch N    auto-rescan every N seconds

## Example output

    $ python port_watch.py 127.0.0.1 --ports 22,80,443 --banner

    Host: 127.0.0.1  ·  Scanner: rust  ·  Time: 0.42s  
    Open:    127.0.0.1:22 [SSH-2.0-OpenSSH_9.6] , 127.0.0.1:80 [nginx/1.18]
    + New:     127.0.0.1:22 [SSH-2.0-OpenSSH_9.6]
    - Closed:  —
    Entropy: 5.21 / 8.00  (state.json)

## How it works

Python first looks for `scan` (or `scan.exe`). If it finds it, it calls it.
Otherwise it does the scan itself with sockets.

Then it saves `state.json` and compares with the previous run. If there's an
`entropy` binary, it computes how "random" the state is.

## Notes

- `state.json` is saved in the same folder. If you delete it, you lose the diff.
- On Linux/macOS, ports below 1024 need sudo.
- On Windows, `scan` becomes `scan.exe` — Python looks for both.
- If you have an old `state.json` in a different format, `_normalize_open()`
  fixes it.

## Warning

Educational project. Only use it on networks/machines you own or have
permission to scan. Scanning other people's systems without permission is
illegal.

## Contact

Contact with author : eliasadam12@outlook.com