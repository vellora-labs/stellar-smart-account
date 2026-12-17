# Security policy

stellar-smart-account is experimental. The code targets the Stellar testnet
only and has not been audited. Do not use it with real funds and do not deploy
the contracts to mainnet.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub Security Advisories:
open the repository's **Security** tab and click **Report a vulnerability**.
Do not open a public issue or pull request for a security report.

If that button is not available, open an issue that only asks the maintainers
for a private contact, without any details of the problem.

A useful report names the affected file and function, describes the impact and,
if possible, includes a test that reproduces the issue: a `cargo test` for the
contracts, or a vitest test for `packages/stellar-classic`.

If you find a secret (a private key, a seed or an API key) committed anywhere in
the history, report it the same way. CI scans every commit with gitleaks, but a
report is still welcome.

## Scope

- `contracts/`: the Soroban smart contracts
- `packages/stellar-classic/`: the classic-payment toolkit (StrKey, XDR,
  signing, Horizon client), published as-is from pre-award work

The demo client under `demo/`, the CI workflows and the test helpers are out of
scope, although reports about them are still welcome.
