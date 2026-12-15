"""Candidate fixed maintenance unit, provision only from trusted console."""

SERVICE_UNIT = """[Unit]
Description=UPS Control verified offline staged maintenance
After=network-online.target
[Service]
Type=oneshot
User=root
Group=root
ExecStart=/usr/bin/python3 -I /usr/local/libexec/pveups-browser-update.py apply
UMask=0077
TimeoutStartSec=900
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
LockPersonality=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK
"""
