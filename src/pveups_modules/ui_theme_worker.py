# Fixed, development-only browser theme worker. No remote executable payloads.
UI_FETCH_USER = "pveups-ui-fetch"
UI_FETCH_UNIT = "pveups-ui-theme-update.service"
UI_FETCH_TAG = "pveups-ui-theme-fetch-v1"
UI_FETCH_SETS = {"ui_theme_dns", "ui_theme_https"}
UI_FETCH_STATES = {"idle", "queued", "checking", "downloading", "verifying", "installing", "applied", "unchanged", "failed"}
UI_FETCH_PENDING = {"queued", "checking", "downloading", "verifying", "installing"}
UI_FETCH_UNIT_TEXT = """[Unit]
Description=UPS Control development theme update
After=network-online.target pveups-firewall.service
[Service]
Type=oneshot
User=root
Group=root
ExecStart=/usr/bin/python3 -I /usr/local/libexec/pveups-web.py ui-theme-worker
ExecStopPost=/usr/bin/python3 -I /usr/local/libexec/pveups-web.py ui-theme-cleanup
TimeoutStartSec=150
TimeoutStopSec=20
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK
"""


def ui_update_read(path, limit, mode=None):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        st = os.fstat(stream.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1 or st.st_mode & 0o022
                or mode is not None and stat.S_IMODE(st.st_mode) != mode):
            fail("Unsafe theme update file.")
        raw = stream.read(limit + 1)
        if len(raw) > limit:
            fail("Theme update file exceeds limit.")
        return raw


def ui_update_status():
    try:
        d = json.loads(ui_update_read(WCFG / ".ui-theme-status.json", 4096, 0o644))
        if (set(d) != {"state", "available", "installed", "digest", "run", "at"}
                or d["state"] not in UI_FETCH_STATES
                or any(not isinstance(d[k], str) or d[k] and not re.fullmatch(p, d[k])
                       for k, p in (("available", r"[0-9a-f]{40}"), ("installed", r"[0-9a-f]{40}"), ("digest", r"[0-9a-f]{64}")))
                or type(d["run"]) is not int or not 0 <= d["run"] < 2**63
                or type(d["at"]) is not int or d["at"] < 0):
            fail("Invalid theme update receipt.")
        if d["installed"]:
            try:
                raw = ui_update_read(WCFG / "ui-theme.json", 4096, 0o644)
                if hashlib.sha256(raw).hexdigest() != d["digest"]:
                    d["installed"] = ""
                    d["digest"] = ""
            except (OSError, ValueError):
                d["installed"] = ""
                d["digest"] = ""
        return d
    except (OSError, ValueError, KeyError, TypeError):
        return dict(state="unavailable", available="", installed="", digest="", run=0, at=0)


def ui_update_record(state, **changes):
    d = ui_update_status()
    if state not in UI_FETCH_STATES or set(changes) - {"available", "installed", "digest", "run"}:
        fail("Invalid theme update state.")
    d.update(state=state, at=int(time.time()), **changes)
    core().put(WCFG / ".ui-theme-status.json", json.dumps(d, sort_keys=True) + "\n", 0o644)
    return d


def ui_update_guard():
    c = core()
    c.root()
    c.vm_only()
    for name in (".receiver-maintenance.json", ".update-recovery.json", ".update-write-in-progress",
                 ".signed-release.json", ".signed-provision.json", ".removal"):
        if os.path.lexists(c.CFG / name):
            fail("Theme download blocked by maintenance or signed-only installation.")
    if ui_update_read(c.CFG / ".managed", 128).strip() != b"1.0.3" or not firewall_ok():
        fail("Require the v1.0.3 development baseline and active managed firewall.")
    st = WCFG.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        fail("Unsafe web configuration directory.")
    ui_update_read(LIB / "pveups-web.py", 4 * 1024 * 1024)


def ui_update_identity():
    u = pwd.getpwnam(UI_FETCH_USER)
    g = grp.getgrnam(UI_FETCH_USER)
    shadow = [line.split(":")[1] for line in Path("/etc/shadow").read_text().splitlines()
              if line.split(":", 1)[0] == UI_FETCH_USER]
    if (not 0 < u.pw_uid < 1000 or u.pw_gid != g.gr_gid or not 0 < g.gr_gid < 1000 or g.gr_mem
            or u.pw_dir != "/nonexistent" or u.pw_shell != "/usr/sbin/nologin"
            or os.getgrouplist(UI_FETCH_USER, u.pw_gid) != [u.pw_gid]
            or len(shadow) != 1 or not shadow[0].startswith("!")):
        fail("Unexpected UI download account.")
    if any(other.pw_name != UI_FETCH_USER and (other.pw_uid == u.pw_uid or other.pw_gid == u.pw_gid)
           for other in pwd.getpwall()):
        fail("UI download account is not exclusive.")
    return u


def ui_update_unit_ok():
    path = Path("/etc/systemd/system") / UI_FETCH_UNIT
    if ui_update_read(path, 8192, 0o644) != UI_FETCH_UNIT_TEXT.encode():
        fail("UI update service differs from the reviewed unit.")
    output = cmd(["/usr/bin/systemctl", "show", "--property=FragmentPath", "--property=DropInPaths",
                  "--property=NeedDaemonReload", "--property=User", "--property=Group", UI_FETCH_UNIT])
    values = dict(line.split("=", 1) for line in output.splitlines())
    if values != dict(FragmentPath=str(path), DropInPaths="", NeedDaemonReload="no", User="root", Group="root"):
        fail("Effective UI update unit differs.")
    return ui_update_identity()


@contextlib.contextmanager
def ui_update_lock(path, wait=15, directory=False):
    flags = os.O_RDONLY | os.O_DIRECTORY if directory else os.O_RDWR | os.O_CREAT
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        st = os.fstat(fd)
        if (not (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
                or st.st_uid != 0 or st.st_mode & 0o022):
            fail("Unsafe UI update lock.")
        end = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= end:
                    fail("Another maintenance operation is active.")
                time.sleep(.2)
        if not os.path.samestat(st, Path(path).lstat()):
            fail("UI update lock inode changed.")
        yield
    finally:
        os.close(fd)


def provision_ui_update():
    c = core()
    c.administrator()
    with ui_update_lock(LIB, directory=True), ui_update_lock("/run/pveups-web-broker.lock"):
        ui_update_guard()
        if setup_required(auth_record()) or draft().get("protection") or draft().get("authorization"):
            fail("Change the initial password and disarm protection for one-time UI service provisioning.")
        path = Path("/etc/systemd/system") / UI_FETCH_UNIT
        if os.path.lexists(path) and ui_update_read(path, 8192, 0o644) != UI_FETCH_UNIT_TEXT.encode():
            fail("Existing UI update service differs.")
        try:
            pwd.getpwnam(UI_FETCH_USER)
        except KeyError:
            try:
                grp.getgrnam(UI_FETCH_USER)
            except KeyError:
                pass
            else:
                fail("Unexpected existing UI download group.")
            cmd(["/usr/sbin/useradd", "--system", "--user-group", "--no-create-home",
                 "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin",
                 "--password", "!", UI_FETCH_USER])
        ui_update_identity()
        if not os.path.lexists(path):
            c.put(path, UI_FETCH_UNIT_TEXT, 0o644)
        cmd(["/usr/bin/systemctl", "daemon-reload"])
        ui_update_unit_ok()
        if not os.path.lexists(WCFG / ".ui-theme-status.json"):
            ui_update_record("idle")
        elif ui_update_status()["state"] == "unavailable":
            fail("Existing UI update receipt needs console inspection.")
        print("Dashboard UI updater provisioned. No network opened or update started.")


def request_ui_update(d, f):
    # The authenticated, CSRF-protected admin session and restricted web
    # broker socket authorize bounded theme data only. Application updates
    # retain their independent password and confirmation requirements.
    if set(f) != {"revision"} or not d.get("revision") or f["revision"] != d["revision"]:
        fail("Refresh the dashboard before updating the UI.")
    ui_update_guard()
    ui_update_unit_ok()
    state = ui_update_status()["state"]
    if state == "unavailable" or state in UI_FETCH_PENDING:
        fail("UI updater unavailable or already running.")
    ui_update_record("queued", available="", run=0)
    try:
        cmd(["/usr/bin/systemctl", "start", "--no-block", UI_FETCH_UNIT])
    except (OSError, sp.SubprocessError):
        ui_update_record("failed")
        raise
    return "UI update queued. UPS monitoring and protection remain unchanged."


def ui_update_nft(batch):
    cmd(["/usr/sbin/nft", "-c", "-f", "-"], input=batch)
    cmd(["/usr/sbin/nft", "-f", "-"], input=batch)


def ui_update_cleanup_rules():
    data = json.loads(cmd(["/usr/sbin/nft", "-j", "list", "table", "inet", "pveups_guard"], timeout=10))
    rules, sets = [], set()
    for obj in data["nftables"]:
        rule = obj.get("rule", {})
        if rule.get("comment") == UI_FETCH_TAG:
            if (rule.get("family"), rule.get("table")) != ("inet", "pveups_guard") or rule.get("chain") not in ("input", "output") or type(rule.get("handle")) is not int:
                fail("Unexpected UI egress rule.")
            rules.append(f'delete rule inet pveups_guard {rule["chain"]} handle {rule["handle"]}')
        item = obj.get("set", {})
        if item.get("name") in UI_FETCH_SETS:
            if (item.get("family"), item.get("table")) != ("inet", "pveups_guard"):
                fail("Unexpected UI egress set.")
            sets.add(item["name"])
    if rules or sets:
        ui_update_nft("\n".join(rules + ["delete set inet pveups_guard " + name for name in sorted(sets)]) + "\n")


def ui_update_open_egress(user):
    ui_update_cleanup_rules()
    batch = ["add set inet pveups_guard " + name + " { type ipv4_addr; flags timeout; timeout 90s; }"
             for name in sorted(UI_FETCH_SETS)]
    for name, ports in (("ui_theme_dns", (("udp", 53), ("tcp", 53))), ("ui_theme_https", (("tcp", 443),))):
        for proto, port in ports:
            batch.append(f'insert rule inet pveups_guard output meta skuid {user.pw_uid} ip daddr @{name} {proto} dport {port} accept comment "{UI_FETCH_TAG}"')
            batch.append(f'insert rule inet pveups_guard input ip saddr @{name} {proto} sport {port} ct state established accept comment "{UI_FETCH_TAG}"')
    dns = set()
    for line in Path("/etc/resolv.conf").read_text().splitlines():
        fields = line.split()
        if len(fields) > 1 and fields[0] == "nameserver":
            ip = ipaddress.ip_address(fields[1])
            if ip.version == 4 and not ip.is_loopback and not ip.is_multicast and not ip.is_unspecified:
                dns.add(str(ip))
    if len(dns) > 8:
        fail("Unexpected DNS configuration.")
    if dns:
        batch.append("add element inet pveups_guard ui_theme_dns { " + ", ".join(sorted(dns)) + " }")
    ui_update_nft("\n".join(batch) + "\n")


def ui_update_child(user, args, *, timeout=15):
    return sp.run(args, check=True, stdout=sp.PIPE, stderr=sp.DEVNULL, stdin=sp.DEVNULL,
                  user=user.pw_uid, group=user.pw_gid, extra_groups=[], umask=0o077, cwd="/",
                  env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"},
                  timeout=timeout).stdout


def ui_update_addresses(user, child=ui_update_child):
    result = {}
    for host in ("api.github.com", "raw.githubusercontent.com"):
        raw = child(user, ["/usr/bin/getent", "ahostsv4", host], timeout=10)
        if len(raw) > 8192:
            fail("Unexpected DNS result.")
        candidates = []
        for line in raw.decode("ascii").splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[1] == "STREAM":
                ip = ipaddress.IPv4Address(fields[0])
                if ip.is_global and not ip.is_multicast:
                    candidates.append(str(ip))
        if not candidates:
            fail("No public IPv4 result for fixed update destination.")
        result[host] = candidates[0]
    return result


def ui_update_download(user, addresses, path, limit, child=ui_update_child):
    # Closed endpoint family: no user URLs, redirects, proxies or curl config.
    api = "https://api.github.com/repos/Ghost47Killer/localpve-ups/"
    raw = "https://raw.githubusercontent.com/Ghost47Killer/localpve-ups/"
    if path == "head":
        url = api + "git/ref/heads/main"
    elif re.fullmatch(r"runs:[0-9a-f]{40}", path):
        url = api + "actions/workflows/ui-theme.yml/runs?branch=main&event=push&head_sha=" + path[5:] + "&per_page=20"
    elif re.fullmatch(r"[0-9a-f]{40}/ui/theme\.(?:json|sha256)", path):
        url = raw + path
    else:
        fail("Unexpected UI update endpoint.")
    args = ["/usr/bin/curl", "-q", "-4", "--fail", "--silent", "--show-error",
            "--connect-timeout", "7", "--max-time", "15", "--max-filesize", str(limit),
            "--proto", "=https", "--tlsv1.2", "--noproxy", "*"]
    for host, address in sorted(addresses.items()):
        args.extend(["--resolve", f"{host}:443:{address}"])
    data = child(user, args + [url], timeout=18)
    if len(data) > limit:
        fail("UI download exceeds size limit.")
    return data


def ui_update_verified(fetch, phase):
    head = json.loads(fetch("head", 8192))
    sha = head.get("object", {}).get("sha", "")
    if head.get("ref") != "refs/heads/main" or not re.fullmatch(r"[0-9a-f]{40}", sha):
        fail("Invalid main revision.")
    phase("downloading", available=sha)
    runs = [r for r in json.loads(fetch("runs:" + sha, 512 * 1024)).get("workflow_runs", [])
            if r.get("head_sha") == sha and r.get("head_branch") == "main" and r.get("event") == "push"]
    if not runs:
        fail("No UI check for the exact revision.")
    r = max(runs, key=lambda x: x["id"])
    if (r.get("status") != "completed" or r.get("conclusion") != "success"
            or r.get("name") != "PVEUPS UI theme checks" or r.get("path") != ".github/workflows/ui-theme.yml"
            or r.get("repository", {}).get("full_name") != "Ghost47Killer/localpve-ups"
            or type(r.get("id")) is not int or not 0 < r["id"] < 2**63):
        fail("UI regression has not passed for the exact revision.")
    phase("verifying", run=r["id"])
    checksum = re.fullmatch(rb"([a-f0-9]{64})  ui/theme\.json\n", fetch(sha + "/ui/theme.sha256", 256))
    raw = fetch(sha + "/ui/theme.json", 4096)
    digest = hashlib.sha256(raw).hexdigest()
    if checksum is None or checksum[1].decode() != digest:
        fail("UI payload checksum mismatch.")
    ui_theme_css(raw)
    return sha, digest, raw, r["id"]


def run_ui_update():
    c = core()
    c.root()
    c.vm_only()
    if not os.environ.get("INVOCATION_ID"):
        fail("Start only through the fixed UI update service.")
    with ui_update_lock(LIB, directory=True), ui_update_lock("/run/pveups-install.lock"):
        try:
            with ui_update_lock("/run/pveups-web-broker.lock"):
                ui_update_guard()
                user = ui_update_unit_ok()
                status = ui_update_status()
                if status["state"] != "queued" or not 0 <= time.time() - status["at"] < 90:
                    fail("Missing or expired dashboard authorization.")
                ui_update_record("checking")
                ui_update_open_egress(user)
            addresses = ui_update_addresses(user)
            ui_update_nft("add element inet pveups_guard ui_theme_https { " + ", ".join(sorted(set(addresses.values()))) + " }\n")
            sha, digest, raw, run = ui_update_verified(
                lambda path, limit: ui_update_download(user, addresses, path, limit), ui_update_record)
            # Egress is removed before committing the bounded data-only file.
            with ui_update_lock("/run/pveups-web-broker.lock"):
                ui_update_cleanup_rules()
                ui_update_guard()
                ui_update_record("installing")
                target = WCFG / "ui-theme.json"
                before = ui_update_read(target, 4096, 0o644) if os.path.lexists(target) else None
                if before != raw:
                    c.put(target, raw.decode("utf-8"), 0o644)
                if ui_update_read(target, 4096, 0o644) != raw:
                    fail("Installed theme readback differs.")
                ui_update_record("unchanged" if before == raw else "applied",
                                 available=sha, installed=sha, digest=digest, run=run)
        except Exception:
            ui_update_record("failed")
            raise


def finish_ui_update():
    c = core()
    c.root()
    c.vm_only()
    if not os.environ.get("INVOCATION_ID"):
        fail("Cleanup only through the fixed UI update service.")
    try:
        ui_update_cleanup_rules()
    finally:
        if ui_update_status()["state"] in UI_FETCH_PENDING:
            ui_update_record("failed")
