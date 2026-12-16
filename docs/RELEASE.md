# Production maintenance

Main is canonical. Isolate changes in branches and PRs. Give each independently released fix or improvement a new version. Use v1.0.5, v1.0.6 and subsequent patches for fixes, v1.1.0 and subsequent minors for substantial compatible additions, and v2.0.0 or another major for incompatible changes. Unpublished attempts need no release. Never reuse a published version for changed code.

1. Record changes in CHANGELOG.md, synchronize versions, run `python3 tools/checksums.py`, verify assembly and checksums and pass applicable regression gates. For this launcher require integrated backend regression and owner-reviewed acceptance before merge.
2. Record the exact merged application SHA, successful main push regression run and UI checks. Complete [MS-06](NEXT-AUDIT-CHECKPOINT.md), [installed and physical validation](VALIDATION.md) and separate owner approval before promotion. Earlier runs cannot authorize a new commit.
3. Generate artifacts from that SHA. Follow [signed preparation](LOCAL-APPLIANCE.md) for owner-controlled signing. Verify checksums and signatures. Tag the application commit once. Publish release notes with its SHA and regression links.
4. Publish the approved version, commit and run ID in release-channel.json in a separate main commit. Append 1.0.0 through 1.0.4 in order to the historical migrations for this transition. Refresh SHA256SUMS. Verify publication CI, tag, artifacts, production discovery and installation on a disposable controller. Record both SHAs. Keep protection off until explicitly reviewed.
