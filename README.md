# echfront — Split-Mode Encrypted Client Hello (RFC 9849)

A wire-level, split-mode ECH front end for hosting many TLS sites behind one
public name. The proxy terminates TCP, inspects exactly one ClientHello per
connection, and splices the raw TLS stream to a backend chosen by the
(decrypted) inner SNI.

## Why split mode

A conventional ECH server terminates TLS itself. This implementation instead
operates purely at the record/handshake layer and never holds the origin
sessions' application traffic in user space after the first ClientHello:

- **Legacy clients are unaffected.** A ClientHello without an ECH extension is
  forwarded byte-for-byte; the proxy behaves as a transparent TCP relay.
- **The inner SNI stays encrypted.** Only the outer public name is visible on
  the wire.
- **No decryption bottleneck.** Steady-state bytes move through the kernel via
  `io.Copy` splice; HPKE work is bounded by a fixed worker pool.
- **Failed/unknown ECH falls back cleanly.** The outer stream is sent to the
  public-name reject endpoint, which completes the outer handshake and returns
  the ECH retry config.

## Package layout

| Package | Responsibility |
| --- | --- |
| `internal/ech` | ECH key pairs, ECHConfig (de)serialization, HPKE trial decryption, ClientHelloOuter AAD, ClientHelloInner reconstruction (Appendix A), GREASE/spoof handling, accept-confirmation math. |
| `internal/record` | Bounded, fragment-safe TLS record reader that reassembles a handshake message across records without trusting a single read. |
| `internal/tls13` | Minimal RFC 8446 TLS 1.3 engine: key schedule, XOR-nonce AEAD record protection, ServerHello/EE/Certificate/CertificateVerify/Finished, and the dual ECH transcript with the 8-byte accept confirmation. |
| `internal/proxy` | SNI router, the three-way routing decision (plain / ECH accepted / ECH rejected), HPKE worker semaphore, idle timeout, metrics, and kernel-splice forwarding. |
| `cmd/ech-keygen` | Generates an HPKE key pair + ECHConfig PEM and prints the base64 ECHConfigList for a DNS HTTPS/SVCB `ech=` parameter. |
| `cmd/ech-frontend` | The proxy daemon (routes file, ECH keys, metrics endpoint). |
| `cmd/ech-backend` | A demo TLS 1.3 origin / reject endpoint. |
| `cmd/interop-server` | Exposes the raw TLS engine on a socket for external interop tools. |

## Request routing

For every inbound connection the front end:

1. Reassembles the first ClientHello (`internal/record`).
2. Runs the ECH decision (`internal/ech`):
   - no ECH / GREASE-only / malformed ECH → **plain passthrough** to the
     default backend, untouched;
   - successful HPKE open → reconstruct the ClientHelloInner, recover the inner
     SNI, and route to that backend, forwarding the inner ClientHello;
   - ECH present but undecryptable → route the outer stream to the reject
     backend, which advertises `retry_configs`.
3. Splices the remainder of the connection with `io.Copy`. The proxy does not
   become a TLS endpoint for origin traffic.

## Correctness highlights

The subtle RFC details are handled explicitly and covered by tests:

- **AAD discipline.** HPKE AAD is the ClientHello *body* (the 4-byte handshake
  header stripped) with `encrypted_ch` zeroed; the accept-confirmation and
  inner transcript instead use the full reconstructed ClientHelloInner.
- **Appendix A reconstruction.** `ech_outer_extensions` references are
  back-filled in wire order, the empty inner session id is replaced with the
  outer one, and the inner ECH marker extension must be exactly one byte `0x01`.
- **Key schedule distinction.** `HKDF-Expand-Label` with a zero-length context
  (used for `key`/`iv`/`finished`) is not the same as `Derive-Secret` over
  `Hash("")` (used for `derived` and the traffic secrets). Conflating the two is
  the classic source of "bad record MAC" against independent implementations.
- **Accept confirmation.** Computed as
  `HKDF-Expand-Label(HKDF-Extract(inner_random, ""), "ech accept confirmation",
  Hash(ClientHelloInner ‖ ServerHelloECH), 8)` and written into the last eight
  bytes of ServerHello.random.
- **Record layer.** Standard XOR-nonce AEAD (`static_iv XOR right-aligned
  sequence number`), inner content type appended, mandatory dummy
  change_cipher_spec, and full-write handling to avoid truncated records.

## Build and test

```sh
go build ./...
go test ./...          # unit + interop tests
go test -race ./...    # race detector
```

The interop tests drive the real `crypto/tls` ECH client against this engine
and assert `ConnectionState.ECHAccepted == true` for both plain and ECH
handshakes, and separately verify the ECHConfig we emit is accepted by the
standard library. The engine also completes a full handshake against
`openssl s_client -tls1_3`.

### End-to-end demo

```sh
# 1. ECH key material
go run ./cmd/ech-keygen -public-name public.example -config-id 3 -out ech.pem

# 2. Routing table (JSON)
cat > routes.json <<'JSON'
{
  "default_backend": "127.0.0.1:9443",
  "routes": [
    {"sni": "secret.therapy.example", "backend": "127.0.0.1:9444"}
  ]
}
JSON

# 3. Front end
go run ./cmd/ech-frontend -listen :443 -ech-keys ech.pem -routes routes.json \
  -debug-addr 127.0.0.1:8080
```

Counters are published at `http://127.0.0.1:8080/debug/vars` under the
`echfrontend` key.

## Scope / limitations

- TLS 1.3 only; TLS 1.2 clients are passed through to a backend that can serve
  them (the proxy itself never negotiates 1.2).
- The bundled engine performs one round trip and does not implement
  HelloRetryRequest recovery (it selects X25519 from the offered shares).
- X25519 HPKE KEM with AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305 AEADs.
