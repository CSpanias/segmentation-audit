# Installation

Segmentation Audit requires Python 3.10 or later, Nmap and the Linux `ip`
command from iproute2. Nmap may require elevated privileges for the selected
source address, ICMP and UDP checks.

Install with [uv](https://docs.astral.sh/uv/):

```bash
# HTTPS
uv tool install git+https://github.com/CSpanias/segmentation-audit

# SSH
uv tool install git+ssh://git@github.com/CSpanias/segmentation-audit.git
```

Verify the installation and update when needed:

```bash
segmentation-audit --help
uv tool upgrade segmentation-audit
```
