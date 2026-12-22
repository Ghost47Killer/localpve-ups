# Production maintenance

## Standard publication

The owner may publish a standard release without a signing key after the software checks below pass. Standard installations trust GitHub, repository maintainers and the approved workflow. SHA-256 detects a changed download against its pinned inventory. It cannot independently authenticate a compromised repository.

1. Use a new version for each release. Merge reviewed changes through a PR. Update the changelog, controller, dashboard, installation instructions and migration support together. Refresh pins with `python3 tools/checksums.py`. Verify deterministic assembly, the complete checksum inventory, migration order and signed-only refusal paths.
2. Require successful PR regression and successful main push regression and UI checks on the exact application commit. Resolve software failures before publishing. Record the application SHA, regression run ID, owner approval and limitations in the release notes.
3. Tag the exact application commit once. Attach its SHA256SUMS, pveups-install.sh and pveups-update.sh and verify the published downloads. Publish the approved version, application SHA, run ID and ordered migration history in a separate main PR. Preserve every existing anchor. Refresh SHA256SUMS for the changed channel file. Never pin the publication commit itself.
4. Verify publication CI, both commit IDs, the tag, fresh installer, PowerShell bootstrap and normal VM updater discovery. Earlier launchers with lower version limits require the [verified one-time replacement](LOCAL-APPLIANCE.md).

## Automatic standard publication (Issue #44)

The trusted main workflow `auto-publish.yml` reconciles production after the main regression/UI workflows complete, every 30 minutes and on manual dispatch. It identifies the first-parent application version transition, requires the next sequential migration, verifies the exact merged application PR and main push receipts, verifies the complete immutable checksum inventory, creates or verifies the release tag/assets, then creates a separate publication PR. It waits for successful publication PR regression before requesting a normal GitHub merge with an exact head lease; no force push or admin bypass. The new production pin names the application commit, not the publication commit.

### Working from chat

Ask the repository-connected chat to implement and test a change on a branch, open a PR, watch required checks and merge the exact tested head when authorized. For a production release, request the next sequential version in the application PR and leave the live channel unchanged. Same-version changes do not publish. Keep the installer banner, dashboard installed label and changelog heading consistent with the controller version. Verify the migration and launcher support the new target.

After merge, monitor exact-main regression, UI and security checks and automatic publication. The trusted main reconciler also wakes on completed regression of its auto-publish branch; scheduled reconciliation remains the fallback. Check the publication merge regression and subsequent audit before reporting success. Verify fresh installer and PowerShell discovery and the previous standard dashboard verifier against the live channel. Report any tests that require equipment separately. Controller updates remain operator initiated.

### Single-command version preparation

On a feature branch after the preceding release has been published and incorporated:

```bash
python3 tools/prepare-release.py --summary "Describe this PR"
```

The tool increments the patch version, aligns controller, website, installer and README, adds a changelog entry and regenerates source bundles and SHA-256 pins. It refuses to prepare another version while the previous release is unpublished. Review and commit the output; protected merge, exact-head checks, independent review and automatic publication remain required. Do not edit the production pin manually. The current schema family remains bounded; future incompatible schemas need explicit migration design.

### Initial setup (owner)

- Enable release immutability in GitHub repository settings before the next release. The publisher verifies the draft before publishing and requires GitHub to report the public release immutable before advancing the channel. Earlier mutable releases remain unchanged.

- Review and merge the automation PR only after its regression checks pass.
- Configure a repository-scoped fine-grained automation credential as the Actions secret `PVEUPS_RELEASE_TOKEN`: Actions read, Contents read/write and Pull requests read/write, with no branch-protection or ruleset bypass. Do not use a personal unrestricted administrator token. GitHub-generated workflow tokens normally suppress downstream workflow events, so a restricted automation credential is required to trigger the publication PR checks. Enforce required regression checks and up-to-date branches in the main ruleset; allow ordinary merge commits.
- Enable scheduled Actions and confirm a successful dry run against a disposable test repository/fixture before allowing automatic production merges. The current implementation does not modify signed-only policy or install on controllers.
- Existing manual publication PRs (e.g. #45) block duplicate automatic publication. Complete the existing PR through the standard policy or close it after review to allow reconciliation.

### Failure and recovery

Inspect Actions logs. Missing/failed/pending/cancelled receipts retain the old production pin. A partial draft can resume by uploading missing files only. A stale main base, divergent ancestry, unexpected PR diff, altered release asset, conflicting tag, incomplete public release or orphaned automatic branch blocks publication and requires review; never force-push, overwrite immutable assets or downgrade. After resolving the issue using ordinary reviewed changes, rerun the reconciler. If an orphan branch is confirmed unused, remove it through normal repository administration before retrying. Verify the publication merge CI, release assets and update discovery; installed/physical acceptance remains independent. Never disable signed-only checks or arm a controller from this workflow.

## Security receipt for v1.0.7 and later

For new application versions beginning with v1.0.7, a successful **PVEUPS security checks** main push run on the exact application SHA is required in addition to the existing regression and UI checks. The publication regression verifies this before a channel change can merge. The updated website verifies the same receipt on check and again on install; a changed receipt requires a new review. A missing, unsuccessful, incomplete or wrong-revision receipt refuses the update. Keep the existing four-field channel schema for older clients. v1.0.6 and earlier remain compatible with the legacy release procedure. This is GitHub-based assurance, not an independent owner signature. Older installed updaters gain client-side verification only after upgrading to a version containing this change; protected publication remains their gate. The v1.0.7 console launcher explicitly supports the new migration; older launchers require the verified replacement.

The automatic publisher also checks the exact application PR and main security job before preparing assets or changing the channel for v1.0.7 and later. The security workflow completion wakes the reconciler. Existing v1.0.6 remains valid.

## Signed-only installations

Signature verification is mandatory for every signed installation. Follow [signed preparation and staging](LOCAL-APPLIANCE.md) with an owner-controlled Ed25519 key, exact CI receipt and increasing sequence. Publish signed metadata only after validating it against the approved application. When no matching signature exists, signed clients must remain on their trusted version. Never remove trust markers, relax rollback checks or substitute the standard launcher for signed staging. The signed dashboard action always requires a verified, console-staged bundle. The separately provisioned standard dashboard action is unavailable to signed installations.

## Deployment readiness

[Independent and installed acceptance](NEXT-AUDIT-CHECKPOINT.md), recovery exercises, effective security checks, extended scale and soak measurements and [physical validation](VALIDATION.md) remain required before operational reliance on automatic protection. Track incomplete tests separately from standard publication. Never report an unperformed test as passed. Keep protection disabled until the applicable checks pass and the operator explicitly reviews and enables it. Publication does not authorize a shutdown test.

## v1.0.11 maintenance candidate

This isolated maintenance candidate addresses two findings from the independent v1.0.10 review: failed unauthenticated logins cannot consume an existing authenticated administrator's power-control quota, and 14-day electrical history recognizes the current accelerated 4.25-second sampling period. The shutdown state machine, transport, polling cadence, history writer and production channel remain unchanged. Optional history continues to have bounded row and time limits and does not run on the monitor's polling or shutdown path. See [candidate review and performance evidence](V1.0.11-ACCEPTANCE.md). Publication requires review, exact-head CI and explicit deployment acceptance; no automatic controller update or physical test is authorized.

## v1.0.7 candidate

PR #43 consolidates electrical history, shutdown documentation and security hardening. The application advances to v1.0.7 with v1.0.6 upgrade and v1.0.7 repair coverage. Keep the existing production pin unchanged until exact PR/main regression, UI and security receipts and the standard publication checks succeed. Independent and installed acceptance remain separate; no physical shutdown is authorized by this release.

## v1.0.6 candidate

PR #37 merged the integrated UI changes, including PR #39. The owner requested a version increase. This candidate does not alter the live production pin; publish only after the exact main application commit passes regression and UI checks. Installed/physical acceptance remains separate and unverified.

## v1.0.5 decision

The owner requested standard publication following PR #35. No signed bundle is planned for this release. Physical tests, installed v1.0.5 acceptance and long-duration testing remain open. Previous VM observations cover only v1.0.4. Verify real telemetry, guest and host shutdown sequencing, recovery and sustained operation before relying on this version.

### v1.0.4 decision

The owner deferred physical testing on candidate `6db8c398295d3a76e93c2e3c9e6384af5e202e6e`. It was never published. Preserve its test record separately from v1.0.5.
