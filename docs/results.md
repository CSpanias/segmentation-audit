# Results and limitations

The report compares the expected access with observations from the selected
source, targets and checks:

- **Connectivity observed:** an ICMP echo reply or an open TCP or UDP port.
- **TCP or UDP response observed:** a closed port was reported. An
  intermediate device may have sent the response.
- **Restricted:** no open or echo response was observed, and no TCP or UDP
  closed-port response established a bidirectional network response. `filtered`
  and UDP `open|filtered` states are noted as limitations; they do not prove
  the path is isolated.
- **Inconclusive:** an unusual host-up or response state does not establish
  connectivity or isolation, for example a localhost-style ICMP response.
- **Incomplete or not tested:** the case did not complete or has not been run.

A lack of response is not proof of isolation. The destination may be offline,
or a host firewall may be blocking the selected checks. Use a known-live
destination or corroborating client evidence where practical. The tool does
not determine which device blocked traffic or automatically confirm findings.

UDP scans can be slow and often produce `open|filtered` results. This state
does not establish that a port is open or that a segment is isolated.
Nmap can aggregate port states; the report preserves the counts and the raw
XML rather than inventing individual results.

The report uses the latest run matching each case and engagement name.
Editing a case or changing the engagement name means previous runs no longer
match it. Incomplete runs and their available evidence remain in the output
directory. Each run updates HTML and either JSON or SureFormat XML, not the
previous runs. Existing unselected report files and legacy `commentary.md`
files are left untouched.

The draft report includes the planned paths, test outcomes, available
evidence, general remediation guidance and references. Expected access comes
from the plan, not a firewall configuration review. Review and tailor the
draft to the engagement before using it in a report.

The commentary identifies the assessment hosts, summarises the planned paths
and outcomes in a table, and describes each case, including incomplete and
untested paths. It explains that results do not establish restrictions on
untested hosts or networks, or in the reverse direction unless separately tested.
It groups meaningful responses by destination, limits long response lists and
summarises inconclusive UDP results instead of listing each one. The complete
observations and raw scan files remain in the evidence section and run
directory. Add client-provided exceptions or testing constraints to the case
notes; these are included as unverified context, not assumed facts.

The HTML report displays commentary and remediation separately. Copy either
section or both as Markdown. Expand the editing section to adjust the copied
text; edits do not change the displayed preview or the saved report files.
