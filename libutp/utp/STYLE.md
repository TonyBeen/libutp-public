# C11 Design And Code Rules

This subtree follows the Google C++ Style Guide where it applies to C, adapted
for strict C11. C has no separate Google style guide; this document makes the
adaptation explicit and is normative for `utp/` production code and tests.

## Mechanical Rules

- Source must be formatted with the local `.clang-format`, whose base style is
  Google. The column limit is 120 and indentation is four spaces (tabs never
  used); these override the Google defaults of 80 columns and two spaces.
- All production code must compile as C11 with extensions disabled and the
  warning set configured in `CMakeLists.txt`; warnings are errors.
- Use `snake_case` for functions and variables, `_t` only for public types,
  and the `UTP_` prefix for public macros and enum values. Public headers use
  stable, path-derived include guards.
- Headers include what they use. Include project headers after C standard
  headers. Do not use VLAs, compiler extensions, implicit conversions that lose
  data, mutable global state, recursion in packet paths, or macro arguments
  with side effects.

## API And Ownership

- A public operation has one explicit owner for every allocation and one
  idempotent cleanup path. Initialization failure leaves its output object
  cleared and safe to clean up.
- Production code obtains memory only through `utp_allocator_t`. Benchmarks
  and test fixtures may use libc allocation directly. Libevent and Mbed TLS
  are narrow third-party exceptions: libevent owns allocations behind a
  process-global allocator hook with no per-Context user data; Mbed TLS owns
  opaque AES-GCM state during AEAD initialization. `crypto.c` allocates that
  state only during AEAD initialization, and neither dependency may allocate
  in packet send/receive paths. Do not emulate Context-specific routing with
  mutable global state. A future Context may instead accept an externally
  owned `event_base`, or establish one documented process-wide allocator
  before any libevent initialization.
- Every externally supplied buffer is `(pointer, length)`; every output buffer
  has an explicit capacity. Never rely on NUL termination for network data.
- Recoverable public errors return `utp_status_t`; private code returns the
  internal error type. No `abort`, assertions, or logging of secret or packet
  payload data is permitted in production paths.
- Public APIs must document ownership, object lifetime, callback reentrancy,
  thread or event-loop affinity, and all resource limits.

## Resource And Performance Rules

- Packet parsing and ACK processing must not allocate. Established-connection
  send paths may acquire `packet_out` objects only from the Connection slab and
  Context shared buffer pools. Those pools grow in fixed-size batches, return
  allocation failures to the caller, and reclaim fully idle buffer batches;
  they must not allocate once per packet or use unbounded work.
- A hash table may rehash only as an admission or management operation. Failed
  rehash must preserve the old table and existing connections; it can reject
  only the new insertion.
- Every untrusted-cardinality collection has a configured maximum, except the
  Context connection inventory: it is deliberately allocator-bounded and must
  return an admission failure on allocation exhaustion. Check integer overflow
  before size arithmetic, allocation, indexing, and counter advancement.
- Any new hot-path container needs a benchmark and a deterministic regression
  test. Measure on a fixed environment before accepting a performance claim.

## Design And Review Rules

- Prefer small interfaces with one responsibility. Do not add a general
  container, abstraction, or callback layer without at least two concrete
  protocol consumers. The `event_loop` adapter is the selected libevent C API
  integration point for the forthcoming Context and is an explicit foundation
  exception while that consumer is being implemented.
- Keep policy in Context/Connection and mechanism in small testable modules.
  Protocol state changes must be explicit enums with checked transitions.
- Changes to parsing, allocation, crypto, retransmission, or indexing require
  normal tests, randomized/differential tests where applicable, allocation
  failure coverage, and UBSan/ASan runs in a supported environment.
- Reviewers reject changes that weaken bounds, silently drop errors, mutate
  existing connection state after a failed admission, or make the packet path
  depend on unbounded work.
- Public status values must not be raw `errno` values. Capture POSIX errors at
  the operating-system boundary using the internal error facility, then map
  them at the public boundary. Errors propagate; logs do not.
- Logs use stack-scoped hierarchical tags. Each tag is at most 256 bytes and
  must identify an operational layer without recording secrets or payloads.
