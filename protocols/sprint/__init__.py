"""Sprint: one paced, authenticated UDP stream of every file, repaired from sparse loss reports.

repair is Sprint's adapter to the shared paced-stream transport
(:mod:`protocols.stream`): numbered packets, ordered reassembly and loss-report
repair; wire owns the datagram and record formats and the capture decoder."""
