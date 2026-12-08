# Writing a protocol for ftlbench

A protocol lives in a *protocol module*: any Python module, `.py` file or package that exports `PROTOCOLS`, an iterable of `Protocol` entries. It can live anywhere; ftlbench imports nothing from it except through discovery. The default set in this repository (`protocols/`) is an ordinary protocol module and is the reference for everything below.

Protocol modules use only `ftlbench.api`:

```python
# my_protocol.py
from ftlbench.api import Protocol, Settings, integer, telemetry

PROTOCOLS = (
    Protocol(
        name="example",                     # candidate.protocol in experiments; unique across modules
        upload=upload_example,              # real upload adapter (section 2)
        lab=ExampleLab(),                   # its receiver in the managed lab (section 4)
        settings=EXAMPLE_OPTIONS,           # candidate-tunable settings (default: none)
        metrics=EXAMPLE_TELEMETRY,          # adapter-reported telemetry, recorded as proto.* fields
    ),
)
```

## 1. Making ftlbench find it

**Name it in the experiment.** No packaging needed: list the module by path (relative to the experiment file) or by dotted name:

```json
{"schema_version": 3, "protocols": ["../my_protocols/my_protocol.py"], "candidates": [{"name": "ex", "protocol": "example"}], "...": "..."}
```

A path may point to a `.py` file or a package directory; its parent directory is put on `sys.path` and passed to the lab's helper processes through `PYTHONPATH`, so the module can also run its own receiver as `python -m my_protocol`. Its module name must not clash with an already importable module.

**Or install it.** A package registers its protocol module under the `ftlbench.protocols` entry-point group, and every installed one is discovered automatically:

```toml
[project.entry-points."ftlbench.protocols"]
my_protocols = "my_protocols"   # a module exporting PROTOCOLS
```

This is how the default set registers (see `pyproject.toml`). Check what ftlbench sees with:

```bash
ftlbench protocols                          # every installed protocol and the module defining it
ftlbench protocols --load ./my_protocol.py  # plus an unpackaged module
```

Two modules may not define the same protocol name. A run's `experiment.json` lists the modules that defined its candidates' protocols, and the run directory archives their source under `source/` beside ftlbench's, so `PYTHONPATH=source ftlbench run --experiment experiment.json ...` reproduces it from the run directory alone.

## 2. Upload adapter

```text
upload(source: Path, files: Files, options: Options, timeout: float) -> None | metrics
```

`files` are ordered `FileEntry(relative, path, size, sha256)` values; `options` are the lab integration's `adapter_options` (which receive the candidate's settings); `timeout` is one absolute deadline for the whole invocation. The lab runs the adapter in a forked worker inside the sender namespace and kills it at the deadline.

Invariants:

- Upload exactly the supplied `files`; never traverse source siblings. Preserve relative paths beneath the destination.
- Enforce one deadline across setup, transfer and cleanup; a trickling peer must not reset it.
- Raise `ValueError` for bad configuration, `TimeoutError` on expiry, another bounded exception on transport failure. Never report success after a partial transfer.
- Take secrets by environment-variable name or local file path; bound and redact error text.
- Reap child processes and process groups on every exit path (`stop_process` helps).

For arrival workloads, opt in with `Protocol(..., streaming=True)`. The adapter then receives a `FileQueue` (also exported by `ftlbench.api`), rather than a snapshot sequence:

- `poll()` returns newly available `FileEntry` values without blocking. `wait()` waits for the next ready batch; iteration blocks and consumes entries once. Do not turn the queue into a list before sending.
- `closed` means no future arrivals remain. An empty poll with `closed == False` is an idle gap, not end of input. Finish only after closure and delivery of all admitted files.
- `started`, `deadline` and `next_arrival_s` expose the monotonic origin, total deadline and next scheduled offset. Keep socket feedback and repairs running while waiting for arrivals.
- `total_files` and `total_bytes` describe the planned workload for counts and capacity limits, not permission to transmit future files.

Keep connections and transfer state alive across idle gaps and admit ready files while previous ones are in flight where the protocol supports it. Fixed-input native clients may retain command boundaries while reusing their transport; document that distinction. Protocols without the capability are rejected during experiment validation, before a run directory exists.

An adapter may return a mapping of counters, or `None`. Wire bytes, frames and lost frames are measured from the captures at both ends of the link, never taken from the adapter. Counters the protocol wants recorded must be declared as telemetry:

```python
EXAMPLE_TELEMETRY = (
    telemetry("repair_payload_bytes", "Retransmitted payload"),  # payload bytes sent again after loss
)
```

Each declared counter the adapter returns becomes a `proto.<name>` row field; statistics summarize it. Undeclared counters are ignored.

References: `protocols/standard/net.py` (in-process HTTP/FTP), `protocols/standard/ssh.py` (bounded subprocesses), `protocols/bsr/benchmark.py` (a separate real sender). When several strategies share one implementation, bind the strategy into the adapter with `functools.partial`, as the reliable family does with `mode`.

## 3. Settings

One declaration drives experiment validation, the options value the adapter runs with, and the generated JSON Schema. Declare the options as a frozen dataclass whose every field is an `option`, and derive the `Settings` from it:

```python
from dataclasses import dataclass
from ftlbench.api import Settings, boolean, integer, number, option

@dataclass(frozen=True, slots=True)
class ExampleOptions:
    chunk_bytes: int = option(integer(default=4096, minimum=1, maximum=65536))
    pace_Bps: float = option(number(default=1e6, exclusive_minimum=0))
    window_bytes: int = option(integer(default=1 << 20, minimum=1))
    fsync: bool = option(boolean(default=False))

    def __post_init__(self):  # rules across fields, which JSON Schema cannot express
        if self.window_bytes < self.chunk_bytes:
            raise ValueError("window_bytes must be at least chunk_bytes")

EXAMPLE_OPTIONS = Settings.of(ExampleOptions, "example-options", "Example protocol options")
```

Unknown keys, wrong types, out-of-range values and combinations `__post_init__` refuses are rejected when the experiment loads, before any output exists; a `number` is checked both as supplied and as the float the adapter will receive, so an integer that would round onto or past a bound is refused. The candidate records only the settings the experiment supplied, exactly as written; they reach the lab integration as `SenderContext.options`, and the adapter turns them into the options value with `EXAMPLE_OPTIONS.resolve(supplied)`, where every omitted field takes its default and `number` fields are floats. `ftlbench schema --root DIR --module my_protocol` writes the experiment schema plus the settings and candidate schemas for your module's protocols, for editor validation of your own experiments.

## 4. Lab integration

Subclass `LabIntegration`. The lab owns namespaces, shaping, capture, timing and verification; the integration owns only what is protocol-specific.

| Member | Purpose |
|---|---|
| `port` | Receiver port on `RECEIVER_ADDRESS`. |
| `tools` | Extra executables, checked before any namespace exists. |
| `python_modules` | `(module, what needs it)` pairs, checked up front and version-recorded. |
| `version_commands` | `(label, argv)` pairs recorded in the manifest. |
| `caveats` | Protocol limitations recorded in the manifest and the report. |
| `describe(protocol)` | Receiver provenance recorded with every trial. |
| `prepare(context)` | Create per-trial credentials in `context.secrets_dir` (mode `0700`, removed after the trial). Return `LabSecrets(settings, redact, environment)`. |
| `receiver(context)` | Build the real receiver; it must bind only `RECEIVER_ADDRESS:port`, write under `context.root`, signal readiness and stop within the shutdown deadline. |
| `adapter_options(context)` | The adapter `Options` for the lab endpoint. Candidates never override addresses, credentials or roots. |
| `payload_decoder(files)` | Required. A fresh goodput decoder per trial: maps a captured forward `Segment` to `(stream, start, end, file)`, the byte range of transfer payload it carries and the relative path of its file when the wire reveals it, or `None`. Exclude protocol overhead where the wire format allows. |

`LabSecrets.settings` reach `receiver()` and `adapter_options()`; `redact` values are scrubbed from every saved log, error and note; `environment` is set only around the upload call. A plaintext protocol's capture still contains its credentials, so they must be unique per trial and listed as a caveat.

Goodput is what the decoder says reached the receiver for the first time: the lab runs it over the sender's capture (first packet per file) and then the receiver's, deduplicating ranges per stream. TCP protocols reuse `TcpStreams` (`exclude_ports` drops control connections; `files` names one connection per file in order, as FTP does); a datagram protocol decodes its own framing, as `CapturedFiles` in `protocols/bsr/wire.py` does.

`SubprocessReceiver` runs a real child process and waits for a readiness line; `context.tools["python"]` is the interpreter to start Python receivers with. References: `protocols/standard/lab.py`, `protocols/bsr/lab.py`, `protocols/stream/integration.py`.

The lab owns the storage layout; the receiver only fills it:

- `context.root` is the delivery directory. It starts empty, and after the trial it must hold exactly the offered files (same relative paths, sizes and SHA-256 digests) and nothing else; any extra file, directory or symlink fails the trial with `failure_phase=verify`. Each file's change time there is taken as its delivery time, so publish a file once it is whole (for example by rename) rather than writing it in place slowly if you want delivery times to mean "complete".
- `context.scratch` is an empty private directory on the same filesystem as `root`, for staging, temporary files and protocol state: a file staged there can be published into `root` with a rename. It is never verified and is removed after the trial.
- Adapters receive the delivery path only if the integration passes it in `adapter_options` (rsync and SCP do, as `SenderContext.receiver_root`).
- A Python receiver that takes file paths from the wire can use `open_destination(root_fd, relative)` from `ftlbench.api`: it rejects absolute, `..`, backslash and empty-component paths (`relative_parts` does just that check), creates the parent directories without following symlinks, and returns `(parent_fd, leaf)` to publish into. `protocols/standard/http_sink.py` and `protocols/bsr/storage.py` use it.

## 5. Checking it

`tests/test_protocol_contract.py` checks every protocol of a protocol module: settings defaults are valid and unknown keys rejected, and the lab integration's `prepare`, `receiver` and `adapter_options` agree on the settings they exchange and it provides a `payload_decoder`. It checks the default set unless told otherwise:

```bash
FTLBENCH_CONTRACT_MODULES=../my_protocols/my_protocol.py python -m unittest tests.test_protocol_contract
```

Then run a one-candidate experiment through the real lab and look at the trial's `lab.log`, captures and report:

```bash
ftlbench run --experiment my-experiment.json --output /tmp/my-protocol
```

Changes to the default set additionally need behavior tests beside the existing ones, `python -m ftlbench schema --module protocols` output committed, and `FTLBENCH_TEST_LAB=1 python -m unittest tests.test_comparison_lab` passing.
