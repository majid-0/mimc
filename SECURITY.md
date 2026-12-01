# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately with GitHub's
private vulnerability reporting: on the repository page, open **Security**, then
**Report a vulnerability**. Include what is affected (file, function or shell command), how to
reproduce it, and what an attacker gains.

A fix is prepared in a private fork and published with an
advisory once a release with the fix is out; you are credited unless you ask not to be.

Do not include real card dumps, keys or UIDs in a report. A synthetic card or a trace with the
identifying bytes replaced is enough.

## Supported versions

Only the latest commit of `main` gets security fixes until the first tagged release.

## Scope

In scope: the library (`mimc/`), the shell app (`apps/nfc_shell`), the samples and the bench
scripts (`scripts/`). The radio drivers are in zephyr-nfc-stack, and the Zephyr and nRF Connect
SDK code is their projects'; report problems there to those projects.
