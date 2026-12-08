# Segmentation Audit

Segmentation Audit is a proof-of-concept command-line tool for authorised
network segmentation assessments. It helps plan directed tests, verify the
source after moving a Kali VM, collect Nmap evidence, and generate an offline
HTML report, JSON results and draft Markdown commentary.

## Requirements

- Python 3.10 or later.
- Nmap and the Linux `ip` command from iproute2 on the assessment VM.
- Suitable privileges for Nmap's specified source and ICMP echo probes.
  Run the assessment commands with the privileges required on your VM.

Install from a local checkout:

```bash
python3 -m pip install .
segmentation-audit --help
```

If Rich and rich-argparse are already available, the tool can also be run from
the checkout without installation using `python3 -m segmentation_audit.cli`
in place of `segmentation-audit`.

Only test explicitly authorised targets, ports and protocols. Confirm the
scan rate, exclusions, timing and suitability of testing production devices
with the client. The documentation addresses in `example-plan.json` are
placeholders, not targets.

## Workflow

1. In a secure engagement directory, create a plan interactively:

   ```bash
   segmentation-audit init
   ```

   This creates `plan.json` in the current directory. Optionally, supply a
   different output path after `init`. Alternatively, copy `example-plan.json`
   to the engagement directory and edit it. Each
   case describes one direction, one expected source IPv4 network and one
   destination IPv4 address or CIDR. Specify any exclusions, ICMP and TCP
   checks, and an approved Nmap maximum rate. The example ports are
   illustrative and are **not** a recommended or authorised profile.
2. Validate and display the plan:

   ```bash
   segmentation-audit plan /secure/engagement/plan.json
   ```

3. Move the VM to the relevant source VLAN and run a case:

   ```bash
   segmentation-audit run /secure/engagement/plan.json \
     --case site1-data-to-pos --output /secure/engagement/assessment
   ```

   The tool checks the Linux route to every non-excluded address, requires
   the same source IP and interface for the whole case, and verifies that the
   source belongs to the expected source network. It displays the commands
   and requires `SCAN` before running them. `--yes` explicitly skips the
   interactive confirmation for authorised unattended use. Routes are checked
   again before each Nmap command, but can change during a scan.

4. Move the same VM to the next VLAN and run the next case, using the same
   plan and output directory. Repeat as time permits. `allowed` exceptions
   tied to a specific source IP require testing from that exact IP: specify
   it as a `/32` and use that host only with the client's permission.
5. Generate or refresh the report:

   ```bash
   segmentation-audit report /secure/engagement/plan.json \
     --output /secure/engagement/assessment
   ```

Open `report.html` locally. `report.json`, `commentary.md` and the `runs`
directory contain the corresponding results and evidence. Keep these files
secure: they contain client network information. Each run gets a separate
directory, including commands, timestamps, Nmap XML, stdout and stderr. The
report uses the latest run for each case; changing a case or the engagement
name means existing runs no longer match it. Incomplete runs are retained and
shown as incomplete. Report files are replaced when the report is regenerated.

To try planning and reporting without scanning:

```bash
segmentation-audit plan example-plan.json
segmentation-audit report example-plan.json --output assessment
```

## Interpreting results

- **Connectivity observed:** an ICMP echo reply or open TCP port was observed.
- **TCP response observed:** a TCP port was reported closed, but no open port
  or echo reply was observed. The response could originate from an intermediate
  device; inspect the evidence before attributing it.
- **No connectivity observed:** the selected checks completed without an echo
  reply, open TCP port or closed TCP port. This does not prove isolation or
  confirm that targets were up; other filtered responses may have occurred.
- **Inconclusive / Incomplete / Not tested:** no conclusion can be drawn from
  the case. Inconclusive includes Nmap host-up reasons that do not establish an
  ICMP echo reply.

Nmap TCP tests use `-Pn -sT` and do not depend on host discovery. Nmap's
`-Pn` host-up status is not treated as proof of connectivity. ICMP testing uses
echo discovery with ARP discovery disabled. Nmap's XML can aggregate closed
ports; the report preserves their count rather than inventing individual port
numbers. The maximum rate is an Nmap setting, not a guarantee of zero impact.

Use a known-live destination or corroborating client evidence where practical.
The tool does not discover policy, confirm destination availability, perform
UDP checks, determine which device blocked traffic, or automatically declare
a finding. It tests sampled sources and selected checks, not every possible
path. Review all observations and the generated commentary against the
client's stated boundaries. The PoC limits each target range to 4096 addresses;
split larger ranges into explicit cases.

## Development

```bash
python -m unittest discover -s tests -v
```
