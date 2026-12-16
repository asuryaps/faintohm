# faintohm

Low-footprint async TCP port scanner, service banner grabber, and live IPv4 packet inspector built in Rust and Python.

Supports Linux, macOS, Windows, and Android (Termux).

## Build & Install

### Linux / macOS / Windows
```bash
pip install maturin rich
maturin develop --release
```

### Android (Termux)
```bash
pkg install rust python clang maturin
pip install rich
maturin develop --release
```

## Usage

### Port Scan
```bash
faintohm scan scanme.nmap.org
faintohm scan 192.168.1.1 -p 1-65535 -c 512 -t 400
faintohm scan 127.0.0.1 -p 22,80,443,8080 --json
```

### Packet Sniffing
Raw sockets require elevated privileges (`sudo` on Linux/macOS/rooted Termux, or Administrator terminal on Windows):

```bash
sudo $(which faintohm) sniff -d 15 -n 50
```
