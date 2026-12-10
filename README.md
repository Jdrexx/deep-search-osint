# Deep Search OSINT Dashboard

![Python](https://img.shields.io/badge/Python-3.11+-blue?style=flat-square&logo=python) ![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi) ![SQLite](https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite) ![RDAP](https://img.shields.io/badge/RDAP-4A90D9?style=flat-square) ![DNS](https://img.shields.io/badge/DNS-003B57?style=flat-square)

Local dashboard for public domain registration metadata and DNS records.

![osint-demo](screenshots/osint-demo.png)

## Features

- Registration metadata from Verisign RDAP, which covers `.com` domains here
- A, MX, NS, and TXT queries via the system `nslookup` command
- Local lookup history stored in SQLite

## Quick Start

Use Python 3.11 or newer and `uv`. Install `nslookup` for live DNS queries
(`dnsutils` on Debian/Ubuntu or `bind-utils` on Fedora).

```bash
uv sync
uv run uvicorn src.main:app --reload --port 8108
```

Open: http://localhost:8108

## Offline DNS snapshot demo

Open [Compare saved DNS snapshots](http://localhost:8108/demo/snapshots) to
inspect three bundled configurations for the fictional domain
`northwind.example`. Select a before and after snapshot to see added, removed,
changed, and unchanged DNS record sets. Each value is shown beside its
snapshot source and UTC capture time. Use **View comparison JSON** for the
same comparison in a machine-readable form.

The snapshot demo runs offline and uses only the bundled records.

The default loopback binding keeps the unauthenticated lookup history on your own machine.

## API

- `GET /` - browser demo
- `GET /api/health` - health check
- `POST /api/lookup` - look up a domain supplied as `{"domain": "example.com"}`
- `GET /api/history` - local lookup history
- `GET /api/demo/snapshots/compare` - compare two bundled snapshots
- `GET /docs` - interactive FastAPI docs

## Verify

```bash
uv run pytest -q
```
