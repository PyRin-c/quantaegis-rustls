# Performance of 0.1.0-rc.1

On this machine a full in-memory TLS 1.3 handshake plus a four-byte application write
took **327 µs**. Both endpoints ran in one process. Network latency, certificate issuance,
configuration construction and session resumption were outside the measurement.

## Measurements

| Operation | Criterion estimate | 95% confidence interval |
| --- | ---: | ---: |
| X25519MLKEM768 exchange, both peers | 142.21 µs | 139.23–145.57 µs |
| TLS 1.3 handshake and first write | 326.74 µs | 311.98–341.65 µs |

The TLS benchmark uses `HybridRequired`, X25519MLKEM768, an Ed25519 certificate chain
and AES-256-GCM. The exchange above is part of the handshake. Do not add the timings.

| QUIC 1-RTT payload | AEAD | Encrypt + decrypt | Payload throughput |
| ---: | --- | ---: | ---: |
| 1,200 B | AES-256-GCM | 685.08 ns | 1.631 GiB/s |
| 1,200 B | ChaCha20-Poly1305 | 3.421 µs | 334.5 MiB/s |
| 16,384 B | AES-256-GCM | 6.779 µs | 2.251 GiB/s |
| 16,384 B | ChaCha20-Poly1305 | 21.874 µs | 714.3 MiB/s |

Throughput counts each payload once per encrypt/decrypt pair. The harness reuses the key
and advances the packet number. It excludes key creation, header protection and transport.
The 16 KiB case measures bulk processing and makes no assumption about network MTU.

## Environment and reproduction

Measured on 2026-12-29 with an Intel Core Ultra 9 285K, Windows 11 Pro x64 (build 26300),
Rust 1.100.1 (`x86_64-pc-windows-msvc`) and Criterion 0.8.2. The isolated
[benchmark workspace](../benches/benches/tls_and_quic.rs) uses its own locked dependency
versions and optimized bench profile. It links AWS-LC for comparison. The filter below
selects only QuantAegis measurements. Each used a three-second warm-up, 100 samples
and a five-second target measurement time. Results vary by build, host and system load.

```sh
cargo bench --manifest-path benches/Cargo.toml --bench tls_and_quic --locked -- quantaegis --noplot
```

## Memory

Five fresh runs of the TLS benchmark reported a median peak process working set of
**7.61 MiB** (range 7.59–7.63 MiB). This includes both peers, Criterion, loaded code
and the comparison harness. It cannot be used as an estimate of the marginal heap
cost of one connection. The following PowerShell commands sample the Windows peak
working-set counter every 25 ms during five-second profiling runs.

```powershell
$build = cargo bench --manifest-path benches/Cargo.toml --locked --bench tls_and_quic --no-run --message-format=json
$bench = ($build | ConvertFrom-Json | Where-Object { $_.target.name -eq 'tls_and_quic' -and $_.executable }).executable
if (!$bench) {throw 'No benchmark binary'}
foreach ($sample in 1..5) {
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $bench
    $info.Arguments = '--bench tls13/handshake_x25519mlkem768_ed25519_aes256/quantaegis_rustls --profile-time 5 --noplot'
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($info)
    $peak = 0L
    while (!$p.WaitForExit(25)) {
        $p.Refresh()
        $peak = [Math]::Max($peak, $p.PeakWorkingSet64)
    }
    if ($p.ExitCode -ne 0 -or $peak -eq 0) {throw "Measurement failed peak $peak status $($p.ExitCode)"}
    $peak / 1MB
    $p.Dispose()
}
```
