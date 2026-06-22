<div align="center">

```
███╗   ██╗ █████╗ ██████╗  █████╗ ██████╗ 
████╗  ██║██╔══██╗██╔══██╗██╔══██╗██╔══██╗
██╔██╗ ██║███████║██║  ██║███████║██████╔╝
██║╚██╗██║██╔══██║██║  ██║██╔══██║██╔══██╗
██║ ╚████║██║  ██║██████╔╝██║  ██║██║  ██║
╚═╝  ╚═══╝╚═╝  ╚═╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝
```

# NADAR — Cyber Threat Intelligence Monitor

**Open source Digital Risk Protection & CTI tool**

[![Python](https://img.shields.io/badge/Python-3.11%2B-blue?style=for-the-badge&logo=python)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=for-the-badge)]()
[![Defensive](https://img.shields.io/badge/Defensive-Tool%20Only-red?style=for-the-badge)]()

</div>

---

## 🎯 What is NADAR?

**NADAR** is an open-source Cyber Threat Intelligence (CTI) tool that automatically monitors your organization's exposure across **8 public OSINT sources**.

It detects credential leaks, ransomware mentions, exposed services, GitHub leaks, and suspicious subdomains — all in one place, with a live terminal dashboard and automatic severity scoring.

> ⚠️ **Strictly defensive tool** — designed to monitor your own organization or assets you are explicitly authorized to assess. Using this tool against unauthorized targets may violate applicable laws (CFAA, NIS2, LCEN...).

---

## ✨ Features

- 🖥️ **Live terminal dashboard** — real-time Rich UI with color-coded findings
- 🔎 **8 OSINT sources** — certificates, ransomware groups, GitHub leaks, paste sites, and more
- 🎯 **Automatic risk scoring** — `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` with weighted algorithm
- 📊 **Multi-format export** — JSON, CSV, and standalone HTML report
- ⚡ **Async scanning** — all sources run concurrently for maximum speed
- 🐳 **Docker support** — run anywhere with zero setup
- 🔑 **Graceful API fallback** — modules with missing keys are silently skipped

---

## 🛡️ Sources Monitored

| Module | Source | Cost | What it detects |
|--------|--------|------|-----------------|
| `crtsh` | [crt.sh](https://crt.sh) | FREE | Subdomains via SSL/TLS certificates |
| `ransomware` | [Ransomware.live](https://ransomware.live) | FREE | Ransomware group claims |
| `github` | [GitHub](https://github.com) | FREE + token | Leaked credentials in public repos |
| `urlscan` | [URLScan.io](https://urlscan.io) | FREE + optional key | Exposed services & admin panels |
| `pastebin` | Paste sites | FREE | Credential dumps & mentions |
| `leakix` | [LeakIX](https://leakix.net) | FREE tier | Misconfigured infrastructure |
| `hibp` | [Have I Been Pwned](https://haveibeenpwned.com) | API key ($3.50/mo) | Breached email addresses |
| `shodan` | [Shodan](https://shodan.io) | API key (free tier) | Open ports, CVEs, service banners |

---

## 🚀 Quick Start

### 1. Clone & install

```bash
git clone https://github.com/YOUR_USERNAME/nadar-cti.git
cd nadar-cti
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure

```bash
cp config.example.yaml config.yaml
# Edit config.yaml with your target organization
```

Minimal `config.yaml`:

```yaml
target: "Acme Corp"
domains:
  - acme.com
  - acme.fr
```

### 3. Run

```bash
# Live dashboard (recommended)
python nadar.py --config config.yaml

# Quick one-liner — no config file needed
python nadar.py --target "Acme Corp" --domains acme.com acme.fr

# Headless mode — for CI/cron jobs
python nadar.py --config config.yaml --no-dashboard

# Run only specific modules
python nadar.py --target "Acme Corp" --domains acme.com --modules crtsh ransomware github
```

### 4. View results

Exports are saved in `./exports/`:

```
exports/
├── nadar_acme_corp_20260622_100000.json   ← structured data
├── nadar_acme_corp_20260622_100000.csv    ← spreadsheet-ready
└── nadar_acme_corp_20260622_100000.html   ← shareable HTML report
```

---

## 🐳 Docker

```bash
# Build
docker build -t nadar-cti .

# Run with your config
docker run --rm \
  -v $(pwd)/config.yaml:/app/config.yaml \
  -v $(pwd)/exports:/app/exports \
  nadar-cti --config /app/config.yaml --no-dashboard
```

---

## ⚙️ Full Configuration Reference

```yaml
target: "Acme Corp"           # Organization name

domains:
  - acme.com
  - acme.fr

keywords: []                  # Extra keywords to search

export_dir: "./exports"

enabled_modules:
  - crtsh
  - ransomware
  - github
  - hibp
  - urlscan
  - pastebin
  - leakix
  - shodan

api_keys:
  hibp: ""           # https://haveibeenpwned.com/API/Key
  shodan: ""         # https://account.shodan.io
  github: ""         # https://github.com/settings/tokens
  urlscan: ""        # https://urlscan.io/user/signup
  leakix: ""         # https://leakix.net

scan:
  timeout: 15
  max_concurrent: 5
  retry: 2

notifications:
  slack_webhook: ""
```

---

## 📁 Project Structure

```
nadar-cti/
├── nadar.py                    # Entry point
├── config.yaml                 # Your local config (never commit with real keys)
├── config.example.yaml         # Safe template for GitHub
├── requirements.txt
├── Dockerfile
├── core/
│   ├── config.py               # Config loader
│   ├── scanner.py              # Async orchestrator + export engine
│   ├── scoring.py              # Risk scoring algorithm
│   └── dashboard.py            # Rich terminal live UI
└── modules/
    ├── base.py                 # Abstract base module + Finding model
    ├── crtsh.py                # Certificate Transparency
    ├── ransomware_live.py      # Ransomware.live
    ├── github_leaks.py         # GitHub public code search
    ├── hibp.py                 # Have I Been Pwned
    ├── urlscan.py              # URLScan.io
    ├── pastebin.py             # Paste sites monitor
    ├── leakix.py               # LeakIX infrastructure leaks
    └── shodan.py               # Shodan port & CVE scanner
```

---

## 🔑 Getting API Keys (optional but recommended)

| Service | Cost | Link | Adds |
|---------|------|------|------|
| GitHub Token | Free | [github.com/settings/tokens](https://github.com/settings/tokens/new) | GitHub leak scanning |
| URLScan.io | Free | [urlscan.io/user/signup](https://urlscan.io/user/signup) | Higher rate limits |
| Shodan | Free tier | [account.shodan.io](https://account.shodan.io) | Port & CVE scanning |
| LeakIX | Free tier | [leakix.net](https://leakix.net) | Infrastructure leaks |
| Have I Been Pwned | $3.50/mo | [haveibeenpwned.com/API/Key](https://haveibeenpwned.com/API/Key) | Breached email discovery |

> Modules without API keys are **silently skipped** — NADAR always runs with whatever is available.

---

## 🤝 Contributing

Contributions are welcome!

1. Fork the repo
2. Create a branch: `git checkout -b feature/new-module`
3. Add your module in `modules/` following `base.py`
4. Register it in `core/scanner.py` → `MODULE_REGISTRY`
5. Open a Pull Request

**Ideas for new modules:**
- [ ] DeHashed credential search
- [ ] AlienVault OTX threat feeds
- [ ] GreyNoise IP reputation
- [ ] Wayback Machine / web archive analysis
- [ ] DNS history (SecurityTrails)
- [ ] Telegram channel monitoring

---

## 🔒 Ethical & Legal Notice

NADAR is a **strictly defensive tool**.

It is designed to monitor your own organization or organizations you have **explicit written authorization** to assess. Using this tool against targets you do not own or have no authorization to test may violate:

- The Computer Fraud and Abuse Act (CFAA)
- The NIS2 Directive (EU)
- The French LCEN law
- Other applicable national cybersecurity laws

The authors take **no responsibility** for any misuse of this tool.

---

## 📜 License

MIT License — see [LICENSE](LICENSE)

---

<div align="center">

⭐ **Star this repo if NADAR helps you protect your organization!**

Made with ❤️ for the Blue Team, SOC analysts, CISOs and CTI consultants.

</div>
