# Upstream TLS negotiation backport — three author reviews, 2026-10-15

Source: `ed036b33e115aa43795236f71df6c8a8bfc36f02` (upstream PR #330).
A real SSLRequest split after four bytes timed out after the unchanged 5s read
budget on the prior ordinary product. The same probe returns `S` in 0.058s on
the successor. Full TLS/auth/query acceptance is separate from this probe.

1. **Causal buffering review.** The old `BufStream::fill_buf` loop repeatedly
   inspected the same short buffered prefix, even after the remaining bytes
   arrived. Yielding did not cause another read. Upstream moves negotiation into
   the actual framed decoder, which waits for missing bytes. Its direct-TLS
   probe uses TCP peek so it does not discard the ClientHello in a buffer.
   Imported the upstream implementation, resolving only old import layouts and
   the fork's yield-based peek-loop conflict. The ordinary processing-loop
   yield and raw byte relay are preserved.
2. **State and compatibility review.** Negotiation's `None` meta-message leaves
   the full startup/cancel packet in the buffer. The caller switches to startup
   state before consuming it. Unit tests prove that exact transition and every
   SSL/GSS prefix, and retain the decoder's new minimum/maximum length checks.
   GSS refusal, SSL acceptance/refusal and direct TLS retain upstream behavior.
   The matching client enum construction is updated. The supported default-
   features-plus-client build passes on Linux. A no-default-features client-only
   build fails with the same 10 errors on both original e4a431a and this source;
   record that existing feature-gating issue in the wider refresh task.
3. **Integration and failure review.** Preserve the existing terminal I/O
   patch, portal completion and authentication changes. Seven live cut points
   split a real SSLRequest, then require TLS, SCRAM and exact row/completion
   responses inside the original setup deadline. The 50ms split separation is
   part of that deadline and only forces the original defect. Server log panic
   deltas are part of the live gate; a connection-task panic cannot be hidden by
   a closed socket. Linux passes all 37 original protocol tests and 7 regression
   tests. macOS's ordinary product build and all 18 packet-module cases pass
   (15 live cases, three in-process controls), with zero new server panics and
   passing source/process guards. All seven split points complete real TLS,
   SCRAM, an exact scalar row, command completion and ReadyForQuery.

These are three author reviews, not independent release approval. The wider
upstream API migration and full release source freeze remain in root TASKS.md.
