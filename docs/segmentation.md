# Segmentation basics

Network segmentation separates systems into different networks or security
zones. Firewalls and other controls limit which traffic can pass between them.
For example, a business might isolate payment systems from its general
corporate network, while allowing selected management systems to connect.

Segmentation testing checks whether observed communication matches the
intended boundaries. A useful question is: if someone gains access to one
network, what can they reach from there?

## What to collect

Before testing, agree with the client on:

- The source and destination networks, and which paths should be isolated
  or permitted.
- Any permitted source exceptions and target addresses that must not be scanned.
- The authorised protocols, ports, scan rate and testing times.
- How to access each source network and, where possible, a known-live
  destination for comparison.

Testing is directional: access from network A to network B does not establish
whether network B can reach network A. Record each direction separately.

## Sampling and limitations

One assessment VM represents one source host, not every host in its network.
Likewise, selected ports and destination hosts are only a sample. An ICMP
reply or open port shows an observed response; silence alone does not prove
isolation. Host firewalls, inactive systems and intermediate devices can all
affect the results.
