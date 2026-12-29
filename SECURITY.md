# Security policy

Please report vulnerabilities **privately**, not in a public issue or pull request:
use GitHub's "Report a vulnerability" button on the Security tab of this repository (private vulnerability reporting).

Useful in a report: the file and function, an input that shows the problem, what you expected and what happened,
and the commit you tested.

In scope: any input that a verifier in this repository accepts when it should refuse it (or the reverse), a crash or
hang on untrusted input, a key or signature check that can be bypassed, a secret written where it should not be.

There is no bug bounty.

Supported versions: the latest release (see `CHANGELOG.md`) and the latest commit of the default branch.

Platforms the CI tests on every push (`.github/workflows/ci.yml`): Linux (`ubuntu-24.04`) and Windows (`windows-2025`)
with Python 3.10 to 3.14, each with and without `slh-dsa`; macOS on Arm (`macos-latest`) and Linux on Arm
(`ubuntu-24.04-arm`) with Python 3.10 and 3.14, macOS on Intel with 3.10 (`macos-15-intel`) and 3.14 (`macos-26-intel`; the
author runs 3.10 to 3.14 on a Mac on Arm before a release), Windows on Arm (`windows-11-arm`) with Python 3.11 and 3.14; all with real SoftHSM2 and OpenBao backends. The liboqs
backend of the SLH-DSA anchors is tested with liboqs 0.17.0 on `ubuntu-24.04`, `ubuntu-24.04-arm`, `windows-2025`,
`windows-11-arm`, `macos-15` and `macos-15-intel` with Python 3.14, and on `ubuntu-24.04` with Python 3.10 too. Other
systems are not tested.
