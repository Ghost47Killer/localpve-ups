"""Opt-in standard updates. No request supplies a URL, upload or executable path."""
GH_REPO = "Ghost47Killer/localpve-ups"
GH_FILES = ("src/pveups.py", "src/pveups-web.py", "updates/pveups-upgrade.py")
GH_UNIT = "pveups-github-update.service"
GH_STATE = ".github-update.json"
GH_PENDING = {"queued", "checking", "installing"}
GH_UNIT_TEXT = """[Unit]
Description=UPS Control verified standard update
After=network-online.target pveups-firewall.service
[Service]
Type=oneshot
User=root
Group=root
UMask=0077
PrivateTmp=yes
ProtectHome=yes
NoNewPrivileges=yes
TimeoutStartSec=0
ExecStart=/usr/bin/python3 -I /usr/local/libexec/pveups-web.py github-update-worker
"""


def gh_guard():
    ui_update_guard(theme_only=False)
    c = core()
    if os.path.lexists(c.CFG / "update-signing-public.pem"):
        fail("Use the signed update procedure.")
    old = ui_update_read(c.CFG / ".revision", 128).decode().strip()
    if not re.fullmatch("[0-9a-f]{40}", old):
        fail("Verify the installed revision at the console.")
    return old


def gh_unit():
    if ui_update_read(Path("/etc/systemd/system") / GH_UNIT, 4096, 0o644) != GH_UNIT_TEXT.encode():
        fail("Verify the application updater at the console.")
    result = cmd(["/usr/bin/systemctl", "show", "-p", "FragmentPath,DropInPaths,NeedDaemonReload,User,Group", GH_UNIT])
    if dict(row.split("=", 1) for row in result.splitlines()) != dict(
            FragmentPath="/etc/systemd/system/" + GH_UNIT, DropInPaths="", NeedDaemonReload="no",
            User="root", Group="root"):
        fail("Effective application updater differs from the approved unit.")
    return ui_update_unit_ok()


def gh_record(state, **fields):
    core().put(WCFG / GH_STATE, json.dumps(dict(state=state, at=int(time.time()), **fields))+"\n", 0o600)


def gh_receipt():
    return json.loads(ui_update_read(WCFG / GH_STATE, 4096, 0o600))


def provision_github_update():
    c = core()
    c.administrator()
    gh_guard()
    provision_ui_update(theme_only=False)
    with ui_update_lock(LIB, directory=True), ui_update_lock("/run/pveups-web-broker.lock"):
        gh_guard()
        d = draft()
        if d.get("protection") is not False or d.get("authorization"):
            fail("Disarm before provisioning.")
        path = Path("/etc/systemd/system") / GH_UNIT
        if os.path.lexists(path):
            if ui_update_read(path, 4096, 0o644) != GH_UNIT_TEXT.encode():
                fail("Existing application updater differs.")
        else:
            c.put(path, GH_UNIT_TEXT, 0o644)
        cmd(["/usr/bin/systemctl", "daemon-reload"])
        gh_unit()
        if not os.path.lexists(WCFG / GH_STATE):
            gh_record("idle")
        print("GitHub application updates enabled. No update requested.")


def gh_status():
    try:
        if any(os.path.lexists(core().CFG / x) for x in
               (".signed-release.json", ".signed-provision.json", "update-signing-public.pem")):
            return {"state": "signed"}
        data = gh_receipt()
        state = data["state"]
        if state == "ready" and 0 <= time.time() - data["at"] < 600:
            return dict(state=state, commit=data["commit"], version=data["version"])
        if state == "applied" and data.get("outcome"):
            return dict(state=state, outcome=data["outcome"])
        if state in GH_PENDING | {"applied", "failed", "current"}:
            return dict(state=state)
        return dict(state="idle")
    except (OSError, ValueError, KeyError, TypeError):
        return dict(state="unavailable")


def gh_download(user, addresses, resource, limit):
    raw = "https://raw.githubusercontent.com/" + GH_REPO + "/"
    api = "https://api.github.com/repos/" + GH_REPO + "/"
    if resource == "pin":
        url = raw + "main/release-channel.json"
    elif re.fullmatch(r"actions/runs/[1-9][0-9]{0,18}", resource):
        url = api + resource
    elif re.fullmatch(r"security-runs/[0-9a-f]{40}", resource):
        url = (api + "actions/workflows/security.yml/runs?branch=main&event=push&head_sha="
               + resource.split("/")[1] + "&per_page=20")
    elif re.fullmatch(r"compare/[0-9a-f]{40}\.\.\.[0-9a-f]{40}", resource):
        url = api + resource + "?per_page=1&page=2"
    elif re.fullmatch("[0-9a-f]{40}", resource[:40]) and resource[40:41] == "/" and resource[41:] in (*GH_FILES, "SHA256SUMS"):
        url = raw + resource
    else:
        fail("Unknown application update endpoint.")
    args = ["/usr/bin/curl", "-q", "-4", "--fail", "--silent", "--show-error", "--proto", "=https",
            "--tlsv1.2", "--noproxy", "*", "--connect-timeout", "7", "--max-time", "15",
            "--max-filesize", str(limit)]
    for host in ("raw.githubusercontent.com", "api.github.com"):
        args.extend(["--resolve", host + ":443:" + addresses[host]])
    data = ui_update_child(user, args + [url], timeout=18)
    if not 0 < len(data) <= limit:
        fail("Invalid GitHub response size.")
    return data


def gh_json(raw):
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            fail("Ambiguous GitHub response.")
        return obj
    return json.loads(raw, object_pairs_hook=unique)


def gh_security_run(fetch, sha, target):
    """Require an exact successful main-push security receipt for future releases."""
    if (not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha)
            or not isinstance(target, str) or not re.fullmatch(r"1\.0\.(0|[1-9][0-9]?)", target)):
        fail("Invalid release identity for security verification.")
    # Existing production releases predate this workflow. Do not strand them.
    if int(target.split(".")[-1]) < 7:
        return None
    data = gh_json(fetch("security-runs/" + sha, 1024*1024))
    runs = data.get("workflow_runs") if isinstance(data, dict) else None
    if not isinstance(runs, list) or len(runs) > 20:
        fail("Invalid release security response.")
    matches = []
    for item in runs:
        if (isinstance(item, dict) and type(item.get("id")) is int
                and 0 < item["id"] < 2**63 and item.get("head_sha") == sha
                and item.get("event") == "push" and item.get("head_branch") == "main"
                and item.get("path") == ".github/workflows/security.yml"
                and item.get("name") == "PVEUPS security checks"
                and isinstance(item.get("repository"), dict)
                and item["repository"].get("full_name") == GH_REPO):
            matches.append(item)
    # Prefer the latest exact run; do not fall back to a stale success after a
    # newer failure, cancellation or incomplete rerun.
    if not matches:
        fail("Release security check not found for this exact commit.")
    latest = max(matches, key=lambda item: item["id"])
    if latest.get("status") != "completed" or latest.get("conclusion") != "success":
        fail("Release security check has not passed for this exact commit.")
    return latest["id"]


def gh_verify(fetch, installed, old, expected=None):
    pin = gh_json(fetch("pin", 8192))
    sha, run, target = pin["commit"], pin["run_id"], pin["version"]
    if (set(pin) != {"version", "commit", "run_id", "migrations"}
            or not re.fullmatch("[0-9a-f]{40}", sha) or type(run) is not int or not 0 < run < 2**63
            or not re.fullmatch(r"1\.0\.(0|[1-9][0-9]?)", target)):
        fail("Invalid production pin.")
    anchors = (["0.3." + str(i) for i in range(2, 6)] + ["0.4." + str(i) for i in range(11)]
               + ["0.5." + str(i) for i in range(5)] + ["1.0." + str(i) for i in range(int(target[4:])+1)])
    if len(anchors) > 100 or pin["migrations"] != anchors or installed not in anchors:
        fail("Missing migration step or downgrade.")
    if expected and (sha, target, run) != (expected["commit"], expected["version"], expected["run"]):
        fail("Approved release changed.")
    ci = gh_json(fetch("actions/runs/" + str(run), 1024*1024))
    if (ci["id"] != run or type(ci["id"]) is not int or ci["head_sha"] != sha
            or ci["repository"]["full_name"] != GH_REPO or ci["head_branch"] != "main"
            or ci["event"] != "push" or ci["status"] != "completed" or ci["conclusion"] != "success"
            or ci["path"] != ".github/workflows/lab-regression.yml" or ci["name"] != "PVEUPS regression checks"):
        fail("Release regression not verified.")
    security_run = gh_security_run(fetch, sha, target)
    if expected and expected.get("security_run") != security_run:
        fail("Approved security receipt changed. Check again.")
    if target == installed or sha == old:
        if target != installed or sha != old or expected:
            fail("Refusing conflicting or replayed release.")
        return None, {}
    compare = gh_json(fetch("compare/" + old + "..." + sha, 1024*1024))
    if compare["status"] != "ahead" or compare["merge_base_commit"]["sha"] != old:
        fail("Release is not a descendant of this installation.")
    inventory = fetch(sha+"/SHA256SUMS", 1024*1024)
    digest = hashlib.sha256(inventory).hexdigest()
    files = {}
    if expected:
        if expected["digest"] != digest:
            fail("Checksum inventory changed.")
        for name in GH_FILES:
            data = fetch(sha + "/" + name, 4*1024*1024)
            matches = [row for row in inventory.decode("ascii").splitlines() if row.split()[1:] == [name]]
            if matches != [hashlib.sha256(data).hexdigest()+"  "+name]:
                fail("Missing, conflicting or incorrect application checksum.")
            files[name] = data
    if gh_json(fetch("pin", 8192)) != pin:
        fail("Release changed during download.")
    release = dict(version=target, commit=sha, run=run, digest=digest, old=old)
    if security_run is not None:
        release["security_run"] = security_run
    return release, files


def gh_admit(d):
    armed = d.get("protection") is True and bool(d.get("authorization")) and bool(d.get("ups"))
    if (not armed and (d.get("protection") is not False or d.get("authorization"))) or d.get("manual_override"):
        fail("Check protection authorization and clear manual overrides before maintenance.")
    job = read_manual_job()
    if job and job["state"] not in ("completed", "expired"):
        fail("Resolve manual requests before maintenance.")
    if d["ups"]:
        if not active("pveups.service"):
            fail("Monitoring must be running.")
        status = json.loads(monitor_command("web-telemetry", timeout=10))
        if (status.get("generation") != d["generation"]
                or not 0 <= time.time() - status["at"] < max(25, d["poll"]*3+10)
                or not all(core().utility_reading(status["readings"].get(u["ip"])) for u in d["ups"])):
            fail("Fresh utility power required from every UPS.")


def request_github_update(d, f):
    apply = f.get("operation") == "install"
    fields = {"operation", "revision"}
    if apply:
        fields.update(("commit", "confirm", "current"))
    if (set(f) != fields or f["operation"] not in ("check", "install")
            or not d.get("revision") or f["revision"] != d["revision"]):
        fail("Refresh Settings and retry.")
    if apply and not check_password(f["current"], auth_record()):
        fail("Enter the current administrator password.")
    old = gh_guard()
    gh_unit()
    if apply:
        gh_admit(d)
    last = gh_receipt()
    if last["state"] in GH_PENDING:
        fail("Update busy. Inspect the service at the console if interrupted.")
    expected = None
    if apply:
        if (last["state"] != "ready" or not 0 <= time.time()-last["at"] < 600
                or last["commit"] != f["commit"] or last["old"] != old or f["confirm"] != "yes"):
            fail("Check GitHub again before installing.")
        expected = last
    # A release lookup is not a configuration change or a maintenance grant.
    # Keep the active monitor's revision and authorization entirely intact.
    if apply:
        d["revision"] = secrets.token_hex(16)
        write_config(d)
    gh_record("queued", armed=apply and d.get("protection") is True, expected=expected, revision=d["revision"], old=old,
              auth=hashlib.sha256(json.dumps(credential_identity(auth_record())).encode()).hexdigest())
    try:
        cmd(["/usr/bin/systemctl", "start", "--no-block", GH_UNIT])
    except Exception:
        gh_record("failed")
        raise
    return ("Update requested. Reconnect after maintenance. Previously enabled protection requires successful safety checks to resume." if apply else
            "Checking GitHub. Refresh Settings in a few seconds for the result.")


def gh_apply(files, release, approval):
    # Only called under the maintenance locks, after closing network access.
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for name in GH_FILES:
            path = root / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(files[name])
        # Run candidate self-tests without root or network access.
        root.chmod(0o711)
        (root / "src").chmod(0o711)
        for name in GH_FILES[:2]:
            (root / name).chmod(0o644)
            ui_update_child(ui_update_identity(), ["/usr/bin/python3", "-I", str(root / name), "self-test"], timeout=120)
        approval()
        spec = importlib.util.spec_from_file_location("verified_upgrade", root / GH_FILES[2])
        upgrade = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(upgrade)
        finish = upgrade.upgrade(core().VERSION, release["version"],
                                 github=(release["commit"], approval, draft().get("protection") is True))
        for name in GH_FILES[:2]:
            if ui_update_read(LIB / Path(name).name, 4*1024*1024) != files[name]:
                fail("Installed application differs from the verified release.")
        return finish


def run_github_update():
    c = core()
    c.root()
    if not os.environ.get("INVOCATION_ID"):
        fail("Start only through the provisioned application service.")
    with contextlib.ExitStack() as locks:
        locks.enter_context(ui_update_lock(LIB, directory=True))
        for name in ("/run/pveups-install.lock", "/run/lock/pveups-web-broker.lock", "/run/pveups-web-broker.lock"):
            locks.enter_context(ui_update_lock(name))
        queued = gh_receipt()
        if queued["state"] != "queued":
            fail("No pending application request.")
        try:
            def approval():
                d = draft()
                auth = hashlib.sha256(json.dumps(credential_identity(auth_record())).encode()).hexdigest()
                if (d["revision"] != queued["revision"] or auth != queued["auth"]
                        or gh_guard() != queued["old"] or not 0 <= time.time()-queued["at"] < 300):
                    fail("Update authorization changed or expired.")
                if queued["expected"] is not None:
                    if (d.get("protection") is True) != queued.get("armed", False):
                        fail("Protection authorization changed.")
                    gh_admit(d)

            if not 0 <= time.time()-queued["at"] < 90:
                fail("Expired update request.")
            approval()
            user = gh_unit()
            gh_record("checking")
            try:
                ui_update_open_egress(user)
                addresses = ui_update_addresses(user)
                ui_update_nft("add element inet pveups_guard ui_theme_https { " +
                              ", ".join(sorted(set(addresses.values()))) + " }\n")
                release, files = gh_verify(lambda key, size: gh_download(user, addresses, key, size),
                                           c.VERSION, queued["old"], queued["expected"])
            finally:
                ui_update_cleanup_rules()
            approval()
            if release is None:
                gh_record("current")
            elif queued["expected"] is None:
                gh_record("ready", **release)
            else:
                gh_record("installing")
                finish = gh_apply(files, release, approval)
                gh_record("applied")
                if finish:
                    outcome = finish()
                    print(outcome)
                    try:
                        gh_record("applied", outcome=outcome)
                    except OSError:
                        print("Unable to persist final protection status.")
        except Exception:
            gh_record("failed")
            raise


def github_update_panel(csrf, s):
    data = s.get("github_update", {})
    state = data.get("state")
    if state in (None, "signed"):
        return ""
    out = '<section class="update-card" data-gh-state="' + esc(state) + '"><h3>GitHub application update</h3><p class="muted">Installed: v' + esc(core().VERSION) + ' · Production</p>'
    if state == "unavailable":
        out += '<p>Enable standard GitHub updates once from the trusted VM console with protection off.</p><pre>sudo python3 -I /usr/local/libexec/pveups-web.py provision-github-update</pre>'
    elif state in GH_PENDING:
        out += '<p role="status">Checking approved release or installing. If interrupted, inspect the console.</p>'
    else:
        ready = state == "ready"
        if ready:
            out += '<p class="good">Update available: v' + esc(data["version"]) + '</p>'
        else:
            out += '<p>' + {"current":"Latest Version",
                            "failed":"Update failed. Inspect the service journal before retrying.",
                            "applied":"Installation completed. Review receiver readiness."}.get(state, "Check the approved release on GitHub.") + '</p>'
        out += '<p class="muted">Standard updates trust GitHub and repository maintainers. No independent owner signature.</p>'
        if ready:
            inputs = hidden("revision", s["revision"]) + hidden("operation", "install")
            inputs += hidden("commit", data["commit"]) + hidden("confirm", "yes")
            out += '<p>Installation interrupts monitoring. Enabled protection will pause and resume only after all safety checks pass. Disabled protection stays off.</p>'
            out += form(csrf, "github_update", inputs + field("current", "Administrator password", "", "password"), "Update", "primary")
        if state == "applied" and data.get("outcome"):
            out += '<p role="status">' + esc(data["outcome"]) + '</p>'
        out += form(csrf, "github_update", hidden("revision", s["revision"]) + hidden("operation", "check"), "Check GitHub", "secondary").replace('<form ', '<form data-gh-check ', 1)
    out += '<p class="muted" data-gh-message role="status"></p>'
    return out + '</section>'
