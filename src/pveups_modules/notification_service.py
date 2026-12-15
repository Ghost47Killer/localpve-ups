"""Candidate unit templates. Provisioning is intentionally not automatic."""

SOCKET_UNIT = """[Unit]
Description=UPS Control local notification ingress
[Socket]
ListenDatagram=/run/pveups-notify.sock
SocketUser=pveups-notify
SocketGroup=pveups-monitor
SocketMode=0660
PassCredentials=yes
RemoveOnStop=yes
[Install]
WantedBy=sockets.target
"""

SERVICE_UNIT = """[Unit]
Description=UPS Control isolated notification sender
Requires=pveups-notify.socket
BindsTo=pveups-firewall.service
After=pveups-notify.socket pveups-firewall.service
[Service]
User=pveups-notify
Group=pveups-notify
ExecStart=/usr/bin/python3 -I /usr/local/libexec/pveups-notify.py
StateDirectory=pveups-notify
StateDirectoryMode=0700
UMask=0077
Restart=on-failure
RestartSec=10
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
LockPersonality=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET
"""
