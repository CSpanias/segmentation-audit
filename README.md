# Segmentation Audit

A proof-of-concept toolkit for authorised network segmentation testing.

[Documentation](https://cspanias.github.io/segmentation-audit/)

## Installation

Install with [uv](https://docs.astral.sh/uv/):

```bash
# HTTPS
uv tool install git+https://github.com/CSpanias/segmentation-audit

# SSH
uv tool install git+ssh://git@github.com/CSpanias/segmentation-audit.git
```

The assessment VM also needs Nmap and the Linux `ip` command. ICMP and UDP
checks may require elevated privileges.

## Workflow

1. **Create a plan** in a secure engagement directory:

   ```bash
   segmentation-audit init
   ```

   Enter named IPv4 networks, then select the source, destination and
   expected access by number for each directed case. ICMP, TCP and UDP
   default to yes; skip any checks that are not authorised. The suggested
   port lists can be changed.

2. **Review the matrix:**

   ```bash
   segmentation-audit plan
   ```

3. **Move the Kali VM to the source network and run each case:**

   ```bash
   segmentation-audit run --case 1
   ```

   The tool verifies the source IP and route, shows the Nmap commands and
   asks for confirmation. Use the ID shown in the matrix and repeat from
   the other source networks.

4. **Generate the report:**

   ```bash
   segmentation-audit report
   ```

   Open `assessment/report.html`. JSON, draft commentary and raw evidence
   are saved alongside it. Protect these files as client data.

Commands use `plan.json` and the `assessment` directory by default. Provide a
different plan filename or `--output` directory if needed.

Only test authorised targets, ports and protocols at an agreed rate. A lack
of response does not prove isolation; UDP `open|filtered` results are
inconclusive. Review the evidence and report before drawing conclusions.
