"""BSR: authenticated UDP with batched selective-repeat delivery.

transfer connects the reliability strategies to real sockets; storage holds the
sender spool and the receiver's verified, durable publication; wire owns the
authenticated envelope; benchmark adapts uploads to experiments; lab starts the
receiver in the managed lab."""
