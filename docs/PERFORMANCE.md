# Performance

## 0.1.0 compared with 0.1.0-rc.1

CI measures the same six operations from the published RC (commit `cd42aba`)
and the proposed change on one Linux runner. Each operation uses 40 samples, a
one-second warm-up and a three-second measurement target per round. The second
round reverses execution order to help distinguish persistent changes from drift.

The [comparison script](../scripts/compare_benchmarks.py) fails CI if the lower
bound of the candidate's 95% confidence interval for median time exceeds **115%**
of the reference upper bound for the same operation in both rounds. Slower median
times above that threshold with overlapping uncertainty are flagged for review.
Missing, duplicate or invalid results also fail the check. The CI job summary
shows both rounds and the `criterion-comparison` artifact retains the measurements
for 14 days. To review the extracted artifact, run
`python3 scripts/compare_benchmarks.py forward reverse` from the repository root
with the paths to those two directories.

On 2026-12-29 we ran both rounds on the Windows host described below and on Ubuntu
24.04 under WSL2 on the same host with Rust 1.100.1. Each percentage is the change
in median time from the RC. Positive values are slower.

| Operation | Windows, RC first | Windows, candidate first | Linux, RC first | Linux, candidate first |
| --- | ---: | ---: | ---: | ---: |
| X25519MLKEM768 exchange | −0.2% | +0.1% | +3.1% | −1.6% |
| TLS 1.3 handshake and first write | −2.3% | −11.4% | +1.0% | +2.5% |
| QUIC AES-256-GCM, 1,200 B | +0.3% | −5.6% | +0.9% | +8.9% |
| QUIC AES-256-GCM, 16,384 B | −0.3% | −0.1% | +3.1% | +0.1% |
| QUIC ChaCha20-Poly1305, 1,200 B | +1.4% | +3.5% | +0.3% | −3.0% |
| QUIC ChaCha20-Poly1305, 16,384 B | +18.2% | +0.3% | −1.3% | −0.2% |

The 16 KiB ChaCha20-Poly1305 result varied between rounds on Windows. Neither round
met the confidence-bound rule. No operation showed a repeatable regression on either
system under this rule. The provider code was unchanged between builds.

## Historical measurements for 0.1.0-rc.1

On this machine a full in-memory TLS 1.3 handshake plus a four-byte application write
took **327 µs**. Both endpoints ran in one process. Network latency, certificate issuance,
configuration construction and session resumption were outside the measurement.

### Measurements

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

### Environment and reproduction

Measured on 2026-12-29 with an Intel Core Ultra 9 285K, Windows 11 Pro x64 (build 26300),
Rust 1.100.1 (`x86_64-pc-windows-msvc`) and Criterion 0.8.2. The isolated
[benchmark workspace](../benches/benches/tls_and_quic.rs) uses its own locked dependency
versions and optimized bench profile. It links AWS-LC for comparison. The filter below
selects only QuantAegis measurements. Each used a three-second warm-up, 100 samples
and a five-second target measurement time. Results vary by build, host and system load.

```sh
cargo bench --manifest-path benches/Cargo.toml --bench tls_and_quic --locked -- quantaegis --noplot
```

### Memory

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
