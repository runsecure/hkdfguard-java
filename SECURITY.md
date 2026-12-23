# Security policy

## Reporting a vulnerability

Please report security problems privately, through GitHub's private vulnerability reporting:
open the repository's **Security** tab and choose **Report a vulnerability**. Don't open a public
issue, pull request or discussion for one.

Include what you can of:

- the module and version affected (`io.github.runsecure:hkdfguard-*`), and the JDK and operating
  system;
- what an attacker needs - access, configuration, input they control - and what they gain;
- steps or code that show it.

We aim to acknowledge a report within five working days, and to agree a disclosure date with you
once a fix is ready. We credit reporters in the advisory unless you ask us not to.

## Supported versions

Fixes go into the latest release line. Before 1.0, that is the most recent 0.x release; upgrade to
it to receive fixes.

## Scope

In scope: the libraries published from this repository, and its build and release workflows.
The native libraries (`hkdfguard-native-linux`, `-mac`, `-windows`) and the other language ports
have their own repositories: report a problem in one of them there. A problem that crosses them,
such as one in the shared value format, can be reported here.

## Verifying a release

Every artifact on Maven Central is signed with the project's PGP key, has a CycloneDX SBOM
(`*-cyclonedx.json`) beside it, and the release workflow attests its build provenance on GitHub.
