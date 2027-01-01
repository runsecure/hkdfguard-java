# Publish a release to Maven Central

Pushing a version tag runs `.github/workflows/release.yml`, which builds and tests every module on
Linux, Windows and macOS, signs the artifacts, uploads them to Maven Central and creates a GitHub
Release. This page covers the one-time setup that workflow depends on, and how to cut a release.

**Publishing to Maven Central is permanent.** A version can never be replaced or deleted, so every
step below that guards the release exists to keep a mistake from becoming one.

## How the release is protected

- **No secret outside one job.** The signing key and the Central token are secrets of the `release`
  environment. Only the `publish` job runs there, and only after a reviewer approves it. The build
  and test jobs, CI, and pull requests from forks can't read them.
- **What is signed is what was tested.** The `bundle` job builds the release once more, with a Maven
  repository of its own. The `check` job stops the release unless the bundle holds exactly the files
  the test jobs built, byte for byte: jars, sources, javadoc, SBOMs and POMs.
- **No build code runs where the secrets are.** Maven runs only in jobs with no secret and no OIDC
  token, each on a runner of its own. The `publish` job checks out nothing and runs no Maven: it takes
  the bundle whose SHA-256 the `check` job recorded, and signs every file in it with the runner's
  `gpg`, in a keyring of its own that is deleted afterwards. It uploads that bundle to Central itself
  (`skipUpload` in the POM stops Maven from doing so).
- **Releases come from `main` only, and from a release key.** Before anything is built, the workflow
  fails a tag on a commit that isn't on `main`, and any tag that isn't annotated, signed with SSH by
  a key in `.github/release-signers`, and made for that name and commit. The keys are read from
  `main`, never from the tagged commit.
- **The GitHub Release holds what was signed.** The `github` job checks the files it downloads against
  the SHA-256 the `publish` job recorded.
- **Provenance.** Every jar and POM gets a GitHub build-provenance attestation, signed through
  Sigstore with the workflow's own short-lived identity. The attestation is made before the upload to
  Central, so a version on Central always has one. Verify one with:

  ```sh
  gh attestation verify <file> --repo runsecure/hkdfguard-java \
    --signer-workflow runsecure/hkdfguard-java/.github/workflows/release.yml \
    --source-ref refs/tags/v1.2.3
  ```

  `--repo` alone would accept an attestation made by any workflow in the repository, run from any
  branch.
- **SBOM.** The release profile writes a CycloneDX SBOM of each published module's compile and
  runtime dependencies (`cyclonedx-maven-plugin`), attached as `<artifactId>-<version>-cyclonedx.json`.
  It is in the bundle, so it is signed and published with the jar.
- **Pinned actions.** Every third-party action is pinned to a commit SHA.

Maven Central has no trusted publishing (publishing with the workflow's OIDC identity and no stored
token, as PyPI, npm and NuGet offer). A Portal user token and a PGP signature are the only way in,
which is why both are stored, and why they are stored as narrowly as GitHub allows. If Central adds
trusted publishing, replace the token with it and delete the two `CENTRAL_TOKEN_*` secrets.

## One-time setup

### 1. Verify the namespace

Sign in to the [Central Portal](https://central.sonatype.com) and register the namespace
`io.github.runsecure`. For a GitHub organization the Portal asks you to prove ownership, by creating
a temporary public repository in the organization named after the verification key it shows. See
[Register a namespace](https://central.sonatype.org/register/namespace/).

### 2. Generate a Portal user token

In the Portal, generate a user token
([Generate a Portal token](https://central.sonatype.org/publish/generate-portal-token/)). It is
shown once, as a username and a password. A token can publish to every namespace its account owns,
so use an account that owns only what this repository publishes.

### 3. Create the signing key

Central checks every file's PGP signature against a public key it finds on a keyserver.

```sh
gpg --quick-generate-key "HkdfGuard releases <releases@example.org>" ed25519 sign 2y
gpg --list-secret-keys --keyid-format long          # note the key's fingerprint
gpg --keyserver keyserver.ubuntu.com --send-keys <fingerprint>
gpg --armor --export-secret-keys <fingerprint>      # the value of MAVEN_GPG_PRIVATE_KEY
```

Give the key a passphrase, and an expiry date you renew rather than none. Use a key made for
releases, never a personal one: its private half is stored in GitHub. Keep an offline copy and its
revocation certificate. Central reads `keyserver.ubuntu.com`, `keys.openpgp.org` and `pgp.mit.edu`
([GPG requirements](https://central.sonatype.org/publish/requirements/gpg/)); `keys.openpgp.org`
publishes a key's identity only after its email address is confirmed.

### 4. Create the `release` environment

In the repository, **Settings > Environments > New environment**, named `release`:

- **Required reviewers:** at least one. This approval is the last human step before a permanent
  publish. Turn on **Prevent self-review** if more than one person can release.
- **Deployment branches and tags:** selected tags only, with the rule `v*`.
- **Environment secrets:**

  | Secret | Value |
  |---|---|
  | `CENTRAL_TOKEN_USERNAME` | The Portal token's username |
  | `CENTRAL_TOKEN_PASSWORD` | The Portal token's password |
  | `MAVEN_GPG_PRIVATE_KEY` | The armored private key from step 3 |
  | `MAVEN_GPG_PASSPHRASE` | Its passphrase |

Add them as environment secrets, not repository secrets: a repository secret is readable by every
workflow in the repository.

### 5. Protect tags and `main`

In **Settings > Rules > Rulesets**:

- A tag ruleset for `v*` that restricts creation, update and deletion to the people who release.
  The release workflow is read from the tagged commit, so who may push a tag decides who may start
  one.
- A branch ruleset for `main` that requires a pull request and the CI checks, and blocks force
  pushes.

### 6. Set up tag signing

The workflow accepts a tag only if one of the SSH keys in `.github/release-signers` on `main` signed
it. That is not the PGP key of step 3: it stays with the person who releases, best on a hardware key
or in an agent, and is never stored in GitHub. Add or remove a key only through a pull request to
`main`. On the machine that tags:

```sh
git config gpg.format ssh
git config user.signingkey ~/.ssh/<release key>.pub
git config gpg.ssh.allowedSignersFile .github/release-signers  # so git tag -v checks it locally
```

### 7. Turn publishing on

Until the repository variable `PUBLISH_TO_MAVEN_CENTRAL` is `true`, a tag produces a signed GitHub
Release and sends nothing to Central. Push a pre-release tag first (see below) and check that run:
the files are signed, the attestation verifies, and the Release holds what you expect. Then set the
variable in **Settings > Secrets and variables > Actions > Variables**.

## Cut a release

1. Run the native integration tests on Windows, macOS and Linux, against the native library
   version this release supports (0.9.4 or later), on the commit you will tag. CI can't: a hosted
   runner has no TPM, Platform Crypto Provider or Secure Enclave, so there the native tests report
   as skipped, and the loader verification and FFM bindings would otherwise ship untested against a
   real library. See [Native integration tests](../../README.md#native-integration-tests) for the
   setup on each platform. Record each run - platform, native library version, commit, and the
   test summary showing no native test skipped - in the description of the pull request that
   merges the release to `main`. Don't tag until all three pass.
2. Merge the release to `main`, and wait for CI to pass on that commit.
3. Tag that commit with a signed tag, and push it. The tag is the version: the workflow stamps it into every POM,
   so the POM's own version doesn't need to match.

   ```sh
   git checkout main && git pull
   git tag -s v1.2.3 -m v1.2.3
   git tag -v v1.2.3
   git push origin v1.2.3
   ```

4. Wait for the `check` job, then approve the `publish` job when GitHub asks. Check the tag and the
   commit, and that the pull request records the three native test runs, before approving.
5. The job waits until Central reports the version published (usually minutes; it gives up after
   40). The GitHub Release is created afterwards.

A `v0.x.y` tag, or one with a suffix such as `v1.2.3-rc.1`, becomes a GitHub pre-release. On Central
every version is simply a version, and equally permanent.

## If a release fails

- **Before "Publish to Maven Central":** nothing reached Central. Fix the cause, delete the tag,
  and tag again. If the attestation step had already run, the attestation for the unpublished
  files stays; it is harmless, since it names files by hash and they were never released.
- **During or after it:** look at the deployment in the Portal before doing anything. If Central
  published the version, it exists for good: don't re-run the job, and release a fix as the next
  version. If Central rejected it, nothing was published, and the same version can be released again:
  fix the cause, delete the tag, and tag again.
- **A leaked token or key:** revoke the token in the Portal and generate another. For the signing
  key, publish its revocation certificate, create a new key and replace both secrets. Versions
  already published stay signed by the old key.
