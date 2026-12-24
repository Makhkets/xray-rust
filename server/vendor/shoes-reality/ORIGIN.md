# REALITY server dependency

MIT-licensed subset of [cfal/shoes 0.3.2](https://github.com/cfal/shoes/tree/11ec08cdca1b8eb21c526a92a39658426a0a2bdb/src/reality).
The published crate archive has SHA-256
`6347e7681d9dd3b3b432f750a5742ecf97bb7e09dac81940443b81f19fb20b31`.

The crate keeps its protocol modules private. This extraction retains the server record layer, its dependencies, buf_reader and slide_buffer. The local lib.rs provides the small destination-name and buffer interfaces it uses. It excludes the separate client, command-line program, DNS, authentication database, and routing code. See LICENSE. Update explicitly after interop testing, independently of client-core merges.

Local changes remove diagnostic logging (including session identifiers),
remove variables used exclusively in diagnostics, and re-export the existing
server configuration decoders. No protocol logging is enabled by the adapter.

The adapter can select the HTTP/2 ALPN extension for HTTP/2 listeners
after the ClientHello parser confirms an h2 offer. The RAW listener
retains the original empty extension list.
