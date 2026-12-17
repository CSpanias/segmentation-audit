# Assessment workflow

Only test explicitly authorised targets, ports and protocols. Agree the
scan rate, exclusions, timing and suitability of testing production devices
with the client before starting.

## 1. Create a plan

From a secure engagement directory, run:

```bash
segmentation-audit plan
```

Enter names and exact IPv4 addresses or CIDRs for the networks involved.
Press Enter to add another network, or enter `n` when the list is complete.
Then create directed cases by selecting the numbered source and destination
networks and the expected access: `isolated`, `allowed` or `unknown`.
The tool generates a case name for each pair. For example, `site1-data` to
`pos` becomes `site1-data-to-pos`. Press Enter to add another directed test,
or enter `n` when the plan is complete.

For each case, choose ICMP, TCP and/or UDP. TCP suggests ports
`22,80,443,445,1433,3389,8080,8443`; optional UDP suggests `53,123,161`.
The ICMP, TCP and UDP prompts default to yes. Press Enter to use a suggested
port list or enter an approved list of your own. Select `none` or enter `n`
at the protocol prompt to skip it. Only select authorised checks. The tool
also asks for an approved Nmap maximum rate, defaulting to 20 packets per
second. Use the default only if it is approved for the engagement.

Destination exclusions are addresses **within the target range** that must
not be scanned. An allowed source exception is a separate case, not an
exclusion. To test an exception tied to a particular source IP, use that
exact host with the client's permission and specify its address as a `/32`.
Each target range is limited to 4096 addresses; split larger ranges into
separate cases.

The plan is saved as `plan.json`, and the assessment matrix is displayed.
Supply a different filename after `plan` if required. Existing plans do not
need a UDP field to remain usable.

## 2. Review the matrix

```bash
segmentation-audit plan --show
```

Check the source, destination, expected access and checks for every case.
The matrix summarises protocols; the complete port lists appear beneath it.
Only explicitly defined cases will be tested. The sample
`example-plan.json` uses documentation addresses and must not be treated as
an authorised scope.

## 3. Run the cases

Move the Kali VM to the relevant source network, then run a case using its
number from the matrix:

```bash
segmentation-audit run --case 1
```

You can also use the case name with `--case`, as in earlier versions. Case
numbers are assigned from the current plan and can change when cases are
edited or reordered, so review the matrix before each run.

The tool checks the route to each non-excluded target and verifies that the
selected source IP belongs to the planned source network. All targets must
use the same source IP and interface. It shows the Nmap commands and requires
`SCAN` before running them. Routes are checked again before each command, but
can change during a scan.

Each run updates `assessment/report.html` and `assessment/report.json`,
including any incomplete evidence if a scan fails or is interrupted. Open
the HTML file locally to view and copy the commentary and remediation.
Add `--csacyber --hostname HOSTNAME` to the run command to generate HTML and
SureFormat XML instead of report JSON. The plan and raw run evidence still
use JSON. The directory also contains raw Nmap evidence. Keep these files secure.

Move the VM and repeat for the other cases. If a case cannot be tested, leave
it untested rather than assuming a result.

The commands use `plan.json` and the `assessment` directory in the current
directory by default. You can provide a different plan filename and, for
`run`, an `--output` directory.
