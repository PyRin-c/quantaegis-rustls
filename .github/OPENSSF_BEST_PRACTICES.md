# OpenSSF Best Practices assessment

Use these references when filling out the [Passing assessment](https://www.bestpractices.dev/en/criteria/0)
for `https://github.com/PyRin-c/quantaegis-rustls`. Check for an existing entry
before [registering the project](https://www.bestpractices.dev/en/projects/new).
The [Scorecard workflow](workflows/scorecard.yml) runs separately from this assessment.

## Evidence for maintainers

| Criteria | Public evidence |
| --- | --- |
| Purpose, installation, API and license | [README](../README.md), [API reference](https://docs.rs/quantaegis-rustls/) and [Apache-2.0 license](../LICENSE) |
| Contributions and change control | [Contribution requirements](../CONTRIBUTING.md), [pull requests](https://github.com/PyRin-c/quantaegis-rustls/pulls?q=is%3Apr+is%3Amerged) and [commit history](https://github.com/PyRin-c/quantaegis-rustls/commits/main/) |
| Versioning and release notes | [Compatibility policy](../CONTRIBUTING.md#api-compatibility), [changelog](../CHANGELOG.md) and [tagged releases](https://github.com/PyRin-c/quantaegis-rustls/releases) |
| Reporting | [Issue forms](https://github.com/PyRin-c/quantaegis-rustls/issues/new/choose), [public issue archive](https://github.com/PyRin-c/quantaegis-rustls/issues?q=is%3Aissue) and [private reporting instructions](../SECURITY.md#reporting-a-vulnerability) |
| Builds, tests and warnings | [Local commands](../CONTRIBUTING.md#verification-before-opening-a-pull-request) and [CI](workflows/ci.yml) cover the feature matrix, Rust 1.88, Clippy and rustdoc. [CI for v0.1.0](https://github.com/PyRin-c/quantaegis-rustls/actions/runs/52468280508) passed. |
| Tests for new behavior | [Test policy](../CONTRIBUTING.md#pull-requests-and-review) and [the change introducing optional TLS 1.2 and RSA signing](https://github.com/PyRin-c/quantaegis-rustls/commit/316699a779073b5562b90d92399dddc9585304a1) with its [integration tests](../tests/cert_resolver_rsa_tls12.rs) |
| Cryptography and delivery | [Defaults and limitations](../SECURITY.md), [standards and test coverage](../docs/AUDIT_SCOPE.md), [v0.1.0 artifacts](https://github.com/PyRin-c/quantaegis-rustls/releases/tag/v0.1.0) and [signature verification](../SECURITY.md#verifying-release-artifacts) |
| Static and dynamic analysis | [CodeQL](workflows/codeql.yml) runs on PRs to `main` and on pushes to `main`. [Release PR checks](https://github.com/PyRin-c/quantaegis-rustls/pull/7/checks) and the [v0.1.0 security workflow run](https://github.com/PyRin-c/quantaegis-rustls/actions/runs/52468285765) document analysis and testing. |

## Items requiring maintainer confirmation

- Check actual response times for bug reports, requests and private reports over the
  periods specified in the assessment. Keep private report details confidential.
- Confirm developer security experience, the status of known issues, time to fix
  confirmed findings and the applicability of individual cryptography criteria.
- Review the answers against the current release. Link a badge in the README only
  after verifying the project's public entry and the status it displays.
