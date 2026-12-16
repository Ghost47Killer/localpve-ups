# Production maintenance

Main is canonical. Isolate changes in branches and PRs. Give each independently released fix or improvement a new version. Use v1.0.5, v1.0.6 and subsequent patches for fixes, v1.1.0 and subsequent minors for substantial compatible additions, and v2.0.0 or another major for incompatible changes. Unpublished attempts need no release. Never reuse a published version for changed code.

1. Record changes in CHANGELOG.md, synchronize versions, run `python3 tools/checksums.py`, verify assembly and checksums and pass applicable regression gates. For this launcher require integrated backend regression and owner-reviewed acceptance before merge.
2. Record the exact merged application SHA, successful main push regression run and UI checks. Complete the [MS-06](NEXT-AUDIT-CHECKPOINT.md) and [validation](VALIDATION.md) requirements for publication, applying only the physical testing exception below. Obtain separate owner approval before promotion. Earlier runs cannot authorize a new commit.
3. Generate artifacts from that SHA. Follow [signed preparation](LOCAL-APPLIANCE.md) for owner-controlled signing. Obtain the required owner signature and verify checksums and signatures. Tag the application commit once. Publish release notes with its SHA and regression links.
4. Publish the approved version, commit and run ID in release-channel.json in a separate main commit. Append 1.0.0 through 1.0.4 in order to the historical migrations for this transition. Refresh SHA256SUMS. Verify publication CI, tag, artifacts, production discovery and installation on a disposable controller. Record both SHAs. Keep protection off until explicitly reviewed.

## Owner deferral of physical testing

The owner may approve publication before specific physical tests have run. This applies to real UPS readings and outages, physical host and guest shutdown, power restoration, and the hardware portion of extended reliability tests.

Record the owner's decision in the release notes with the version, full application commit, outstanding checks, risks and follow-up owner. Mark each deferred check **NOT RUN — owner deferred**. Keep it open in the readiness matrix until measured results are recorded. A different commit requires its own decision. Failures and known release blockers cannot be reclassified as deferrals.

Independent software acceptance, installed security and recovery checks, simulated scale and soak checks, exact-commit CI, checksums, owner-controlled signing and signature verification remain mandatory. Publication grants no permission to run live shutdown tests. Keep automatic protection off until the applicable physical checks pass and the operator explicitly reviews and enables it.

### v1.0.4 decision

The project owner approved publication of `6db8c398295d3a76e93c2e3c9e6384af5e202e6e` subject to the remaining requirements and accepted the risk of postponing the physical checks above. All are **NOT RUN — owner deferred** for this candidate. The owner will verify telemetry accuracy, actual shutdown ordering, recovery and sustained hardware behavior before relying on automatic protection.
