# Desktop RFB protocol core — 14 November 2026

Source `483e62ff7c12925d9ec43b98290453a3b5bb4e55` implements the internal trusted-gateway RFB framing core. It is not connected to a public endpoint. Desktop authorization, guest transport, image/browser assets and actual desktop acceptance remain open. See the [complete contract and remaining gates](../desktop-implementation.md).

The core validates a strict RFB 3.8/None/shared handshake in both directions, constrains server geometry to at most 1280×800 and 32-bit true color, and caps the display name at 128 bytes. Client encoding requests are consumed completely and rewritten to Raw only. Viewer key/pointer messages fail before reaching the backend; interactive mode permits validated keyboard/pointer messages. Clipboard, resize and unknown extensions are refused in both modes. Hostile server rectangles, unsupported encodings and cumulative oversized pixel updates are rejected. Pixel forwarding uses 32 KiB chunks without allocating a whole framebuffer.

Both connections are owned and closed on failure/cancellation, including invalid arguments. The relay joins both forwarding workers. Handshake and write deadlines are 10 and 15 seconds respectively. Rate, session/attachment limits, idle policy and authority renewal belong to the pending authenticated integration; none is inferred from this parser.

## Validation

- `TMPDIR=/tmp go test -race ./internal/desktoprfb` passed in 1.712s after the final ownership fix.
- `go vet ./internal/desktoprfb` and `git diff --check` passed.
- `go test ./internal/desktoprfb -run '^$' -fuzz FuzzClientParserBounded -fuzztime=20s -parallel=2` passed after 1,738,781 executions in 21.290s. The only subsequent edit added invalid-argument ownership coverage and its import; parser code was unchanged.
- Independent `net.Pipe` tests cover real handshake/Raw forwarding, fragmented input, viewer versus control permissions, clipboard denial and cancellation during blocked reads/writes in both directions.
- Server tests cover a fragmented full 1280×800 framebuffer, malformed/truncated headers and pixels, rectangle bounds, overlap-inclusive byte budgets, unsupported message types and short writes.
- The source review found an invalid-argument connection ownership leak; the nonnil counterpart now closes and a regression test verifies it. Adding that test first exposed a missing test-only import; the final race run above includes the correction.

All validation was local. No remote lab changes, package/image builds, new listening ports or production deployment occurred. These checks establish protocol behavior under the tested transports, not authenticated desktop availability or browser performance. M3-03 and the original M0–M7 exit gates remain open.
