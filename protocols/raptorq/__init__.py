"""RaptorQ: one paced, authenticated, fountain-coded UDP stream of every file.

repair is RaptorQ's adapter to the shared paced-stream transport
(:mod:`protocols.stream`): source blocks, repair-symbol sizing and need-report
repair; encoder is the sender's encoder process; wire owns the datagram format,
block layout and capture decoder."""
