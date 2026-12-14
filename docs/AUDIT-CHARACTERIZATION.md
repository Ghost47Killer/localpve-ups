# Audit-only branch

This branch is based on main commit `91f5a0b5a8ac6c02df4eefc0846859455fcbda62`. It adds characterization tests and a dedicated read-only workflow only. No application, production manifest, installer, firewall, or release channel changes are included. A passing characterization test means the described existing defect or behavior was reproduced; it does not mean that the defect is fixed. No real UPS, Proxmox host, SSH, or systemd command is used. Do not merge or deploy this branch as a release.
