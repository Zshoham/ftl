"""Analysis and presentation of one run's artifacts.

capture reads the lab's PCAP/PCAPNG captures; timeline and goodput turn them
into per-trial timelines, transfer phases and first-time payload; statistics
summarizes repeated trials with bootstrap intervals and matched-pair
differences; comparison renders the self-contained ``report.html`` from them."""
