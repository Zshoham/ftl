"""The paced-stream transport under Sprint and RaptorQ.

``transport`` owns everything the two protocols share: the source stream,
pacing, authentication, sessions, publication, completion, deadlines and the
CLI. A protocol is a repair adapter at its seam (``SenderRepair`` and
``Reassembly``) declared as a ``StreamProtocol``; ``integration`` turns that
declaration into the Lab integration, the upload adapter and the registry
entry; ``wire`` holds the framing and record stream every stream protocol
shares."""
