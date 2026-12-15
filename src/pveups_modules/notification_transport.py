"""TLS-only email and webhook delivery primitives for an isolated sender.

Configured IPv4 addresses are explicit firewall targets, while TLS verifies
the separately configured certificate hostname. No DNS, proxy, redirects,
arbitrary HTTP methods, or web-service network access.
"""
from email.message import EmailMessage
import http.client
import ipaddress
import json
import re
import smtplib
import socket
import ssl

TIMEOUT = 5
MAX_BODY = 16384


def endpoint(config):
    address = ipaddress.IPv4Address(config["address"])
    if address.is_unspecified or address.is_multicast or address.is_loopback or address.is_link_local or address.is_reserved:
        raise ValueError("Invalid notification destination address.")
    host = config["hostname"]
    if not isinstance(host, str) or len(host) > 253 or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", host):
        raise ValueError("Invalid TLS hostname.")
    if any(not part or len(part) > 63 or part.startswith("-") or part.endswith("-") for part in host.split(".")):
        raise ValueError("Invalid TLS hostname.")
    port = config["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid notification port.")
    return str(address), host, port


def secret(value):
    if not isinstance(value, str) or len(value) > 1024 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("Invalid credential.")
    return value


def message_bytes(event):
    # Exact event envelope; reject callers trying to send arbitrary data.
    if set(event) != {"id", "kind", "severity", "subject", "at"}:
        raise ValueError("Unexpected notification payload.")
    if not re.fullmatch(r"[0-9a-f]{64}", event["id"]):
        raise ValueError("Invalid notification ID.")
    body = json.dumps(event, allow_nan=False, separators=(",", ":")).encode()
    if len(body) > MAX_BODY:
        raise ValueError("Notification payload too large.")
    return body


class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, address, hostname, port):
        super().__init__(hostname, port=port, timeout=TIMEOUT, context=ssl.create_default_context())
        self.address = address

    def connect(self):
        raw = socket.create_connection((self.address, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def webhook_config(config):
    address, hostname, port = endpoint(config)
    if port != 443:
        raise ValueError("HTTPS webhooks must use port 443.")
    path = config["path"]
    if (not isinstance(path, str) or not 1 <= len(path) <= 1024 or not path.startswith("/")
            or path.startswith("//") or "\\" in path or "#" in path
            or any(ord(c) < 33 or ord(c) > 126 for c in path)):
        raise ValueError("Invalid webhook path.")
    secret(config.get("token", ""))
    return address, hostname, port, path


def webhook(config, event, connection=PinnedHTTPS):
    address, hostname, port, path = webhook_config(config)
    body = message_bytes(event)
    headers = {"Content-Type": "application/json", "Idempotency-Key": event["id"]}
    if config.get("token"):
        headers["Authorization"] = "Bearer " + secret(config["token"])
    conn = connection(address, hostname, port)
    try:
        try:
            conn.connect()
        except ssl.SSLCertVerificationError:
            return "permanent"
        except OSError:
            return "retryable"
        # From the first request byte onward, transport failure is ambiguous.
        try:
            conn.request("POST", path, body=body, headers=headers)
            status = conn.getresponse().status
        except (OSError, http.client.HTTPException):
            return "uncertain"
        if 200 <= status < 300:
            return "accepted"
        # No redirects, or retries after an HTTP response that could have side effects.
        return "permanent"
    finally:
        conn.close()


class PinnedSMTP(smtplib.SMTP):
    def __init__(self, address, hostname, port):
        self.address = address
        super().__init__(hostname, port=port, timeout=TIMEOUT, local_hostname="ups-control")

    def _get_socket(self, host, port, timeout):
        return socket.create_connection((self.address, port), timeout)


class PinnedSMTPS(smtplib.SMTP_SSL):
    def __init__(self, address, hostname, port):
        self.address = address
        super().__init__(hostname, port=port, timeout=TIMEOUT, local_hostname="ups-control",
                         context=ssl.create_default_context())

    def _get_socket(self, host, port, timeout):
        raw = socket.create_connection((self.address, port), timeout)
        try:
            return self.context.wrap_socket(raw, server_hostname=self._host)
        except BaseException:
            raw.close()
            raise


def mailbox(value):
    if not isinstance(value, str) or len(value) > 254 or not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_{}|~-]+@[A-Za-z0-9.-]+", value):
        raise ValueError("Invalid email address.")
    return value


def email_config(config):
    address, hostname, port = endpoint(config)
    mode = config["mode"]
    if (mode, port) not in (("tls", 465), ("starttls", 587)):
        raise ValueError("Use SMTP TLS on 465 or required STARTTLS on 587.")
    sender = mailbox(config["sender"])
    recipients = config["recipients"]
    if not isinstance(recipients, list) or not 1 <= len(recipients) <= 16:
        raise ValueError("Invalid email recipients.")
    recipients = [mailbox(x) for x in recipients]
    username, password = secret(config.get("username", "")), secret(config.get("password", ""))
    if bool(username) != bool(password):
        raise ValueError("Incomplete SMTP credentials.")
    return address, hostname, port, mode, sender, recipients, username, password


def email(config, event, smtp=PinnedSMTP, smtps=PinnedSMTPS):
    address, hostname, port, mode, sender, recipients, username, password = email_config(config)
    body = message_bytes(event)
    msg = EmailMessage()
    msg["From"], msg["To"] = sender, ", ".join(recipients)
    msg["Subject"] = "UPS Control: " + event["kind"].replace("_", " ")
    msg["Message-ID"] = "<" + event["id"] + "@ups-control.local>"
    msg.set_content(body.decode())
    conn = None
    try:
        try:
            conn = (smtps if mode == "tls" else smtp)(address, hostname, port)
            if mode == "starttls":
                conn.ehlo()
                conn.starttls(context=ssl.create_default_context())
                conn.ehlo()
            if username:
                conn.login(username, password)
        except (ssl.SSLCertVerificationError, smtplib.SMTPAuthenticationError, smtplib.SMTPNotSupportedError):
            return "permanent"
        except (OSError, smtplib.SMTPException):
            return "retryable"
        try:
            refused = conn.send_message(msg, from_addr=sender, to_addrs=recipients)
        except (OSError, smtplib.SMTPException):
            return "uncertain"
        # Partial delivery is ambiguous for the entire destination; do not replay.
        return "uncertain" if refused else "accepted"
    finally:
        if conn:
            conn.close()
