SCCM5310 Week 9 DNS Coursework
=============================

Submission files
----------------
topo.py       Mininet topology for Task 1
resolver.py   DNS client and iterative resolver for Tasks 2-4
mark.txt      Completed functionality checklist and self-assessment

Environment
-----------
Run the coursework in the supplied Linux devcontainer with Mininet and
BIND9 installed. Keep the supplied testbed/ directory and its DNS
configuration and zone files in the coursework project; the DNS servers
load their configuration from that directory.

Running the topology
--------------------
From the coursework project root, with the submitted topo.py in that
directory, run:

    python3 topo.py

At the Mininet prompt, test connectivity with:

    pingall

Some pings involving the lossy DNS server may fail because its link is
configured with 10% packet loss. Exit Mininet with:

    exit

Running DNS queries
-------------------
While the topology is running, use the Mininet prompt to query a specific
DNS server, for example:

    host python3 resolver.py --server 10.0.1.2 lab. MX

To resolve iteratively from the root server and display the query trace:

    host python3 resolver.py --root 10.0.0.2 haris.sccm5310.lab. A --trace

The resolver supports A, NS, CNAME, MX and TXT records. It uses UDP with
timeouts and retries, and follows referrals using available glue records.
