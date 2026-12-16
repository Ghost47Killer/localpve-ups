# Production maintenance

## Standard publication

The owner may publish a standard release without a signing key after the software checks below pass. Standard installations trust GitHub, repository maintainers and the approved workflow. SHA-256 detects a changed download against its pinned inventory. It cannot independently authenticate a compromised repository.

1. Use a new version for each release. Merge reviewed changes through a PR. Update the changelog, controller, dashboard, installation instructions and migration support together. Refresh pins with `python3 tools/checksums.py`. Verify deterministic assembly, the complete checksum inventory, migration order and signed-only refusal paths.
2. Require successful PR regression and successful main push regression and UI checks on the exact application commit. Resolve software failures before publishing. Record the application SHA, regression run ID, owner approval and limitations in the release notes.
3. Tag the exact application commit once. Attach its SHA256SUMS and installer and verify the published downloads. Publish the approved version, application SHA, run ID and ordered migration history in a separate main PR. Preserve every existing anchor. Refresh SHA256SUMS for the changed channel file. Never pin the publication commit itself.
4. Verify publication CI, both commit IDs, the tag, fresh installer, PowerShell bootstrap and normal VM updater discovery. Earlier launchers with lower version limits require the [verified one-time replacement](LOCAL-APPLIANCE.md).

## Security receipt for v1.0.7 and later

For new application versions beginning with v1.0.7, a successful **PVEUPS security checks** main push run on the exact application SHA is required in addition to the existing regression and UI checks. The publication regression verifies this before a channel change can merge. The updated website verifies the same receipt on check and again on install; a changed receipt requires a new review. A missing, unsuccessful, incomplete or wrong-revision receipt refuses the update. Keep the existing four-field channel schema for older clients. v1.0.6 and earlier remain compatible with the legacy release procedure. This is GitHub-based assurance, not an independent owner signature. Older installed updaters gain client-side verification only after upgrading to a version containing this change; protected publication remains their gate. The console launcher's future migration support remains a separate release task.

## Signed-only installations

Signature verification is mandatory for every signed installation. Follow [signed preparation and staging](LOCAL-APPLIANCE.md) with an owner-controlled Ed25519 key, exact CI receipt and increasing sequence. Publish signed metadata only after validating it against the approved application. When no matching signature exists, signed clients must remain on their trusted version. Never remove trust markers, relax rollback checks or substitute the standard launcher for signed staging. The signed dashboard action always requires a verified, console-staged bundle. The separately provisioned standard dashboard action is unavailable to signed installations.

## Deployment readiness

[Independent and installed acceptance](NEXT-AUDIT-CHECKPOINT.md), recovery exercises, effective security checks, extended scale and soak measurements and [physical validation](VALIDATION.md) remain required before operational reliance on automatic protection. Track incomplete tests separately from standard publication. Never report an unperformed test as passed. Keep protection disabled until the applicable checks pass and the operator explicitly reviews and enables it. Publication does not authorize a shutdown test.

## v1.0.6 candidate

PR #37 merged the integrated UI changes, including PR #39. The owner requested a version increase. This candidate does not alter the live production pin; publish only after the exact main application commit passes regression and UI checks. Installed/physical acceptance remains separate and unverified.

## v1.0.5 decision

The owner requested standard publication following PR #35. No signed bundle is planned for this release. Physical tests, installed v1.0.5 acceptance and long-duration testing remain open. Previous VM observations cover only v1.0.4. Verify real telemetry, guest and host shutdown sequencing, recovery and sustained operation before relying on this version.

### v1.0.4 decision

The owner deferred physical testing on candidate `6db8c398295d3a76e93c2e3c9e6384af5e202e6e`. It was never published. Preserve its test record separately from v1.0.5.
