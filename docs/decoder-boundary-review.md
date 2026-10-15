# Decoder boundary repair — three author reviews, 2026-10-15

Scope: bounded, fallible frontend/backend message decoding. Base `e4a431a`
retains the product's existing terminal-I/O and streaming portal fixes. This
change does not replace the fork with upstream. All three reviews are author
reviews; independent release review remains open.

1. **Frame ownership and failure paths.** Checked signed/minimum/maximum lengths,
   incomplete frames without consumption, exact isolated body consumption,
   every scalar read, counted allocation, variable slice and string terminator.
   No catch-unwind in production, no missing bytes read from the next frame.
   Password-family deferred coercion also checks final consumption. Removed an
   unnecessary `BytesMut::clone` from DataRow validation: borrow the retained
   buffer through a slice cursor instead. Existing ordinary I/O terminal policy
   is untouched.
2. **Protocol compatibility.** Compared PostgreSQL's message formats and
   upstream count-validation patch `73bff846799dec08a736d1aa19622cb3cf108bd5`.
   Reused its size-aware helper/error and extended it to all counted reads.
   Preserve NULL (-1) versus empty and arbitrary binary payloads; reject values
   below -1. Bind format codes/count relationships and Close/Describe target
   tags are checked. Execute's signed row limit is unchanged (nonpositive
   values are valid). SSL/GSS fixed lengths, startup terminators and protocol
   3.0 versus 3.2 cancel-key sizes were reviewed. No increased packet limits.
3. **Test independence, costs and integration.** Hand-authored wire cases
   exercise 25 grammars, each real partial frame, every truncated complete body,
   extra bytes and adjacent valid frames. Negative expectations assert errors,
   not mere lack of process death. Positive controls include UTF-8, NULL/empty/
   binary parameters and 65,535 parameter OIDs. The deterministic byte corpus
   covers all frontend/backend dispatch tags without panics or neighbour
   consumption. Corrected the old DataRow roundtrip fixture's false zero field
   count. Linux passes 37 original unit tests and 6 regression tests against
   unchanged source modules via a lightweight protocol-only manifest; this
   avoids compiling unrelated database examples. macOS owns ordinary product
   build and authenticated TLS integration separately. Test limits unchanged.

Source: <https://www.postgresql.org/docs/current/protocol-message-formats.html>.
Upstream alone still fails all six original malformed cases, including a Bind
panic; its valid fragmentation/adjacency control passes. Full refresh remains
in root TASKS.md, including changed portal/results APIs and all local patch
compatibility requirements. Codec test success is not release qualification.
