# Fixed presentation registry. Layout cannot construct arbitrary requests.
UI_PRIMARY_MENU = {"dashboard": ("Dashboard", "▦"), "ups": ("UPS", "▣"),
                   "protection": ("Protection", "◇"), "testing": ("Testing", "✓"),
                   "events": ("Events", "≡"), "history": ("History", "⌁"),
                   "settings": ("Settings", "⚙"), "nodes": ("Proxmox nodes", "▤"),
                   "policy": ("Shutdown policy", "◇")}
UI_REQUIRED_MENU = tuple(list(UI_PRIMARY_MENU)[:7])
UI_PROTECTION_MENU = {"nodes": "Proxmox nodes", "policy": "Shutdown policy"}
UI_SETTINGS_MENU = {"network": "Network", "security": "Security", "monitoring": "Monitoring",
                    "notifications": "Notifications", "backups": "Backup & updates"}
# Canonical labels protect the meaning of controls. New shortcuts can only
# navigate, open an existing reviewed form, or run an existing read-only test.
UI_SHORTCUTS = {
    "open-dashboard": ("page", "dashboard", "Dashboard"),
    "open-ups": ("page", "ups", "UPS management"),
    "open-nodes": ("page", "nodes", "Proxmox nodes"),
    "open-policy": ("page", "policy", "Shutdown policy"),
    "open-testing": ("page", "testing", "Testing & simulation"),
    "open-events": ("page", "events", "Events & logs"),
    "open-history": ("page", "history", "UPS history"),
    "open-settings": ("page", "settings", "Settings"),
    "add-ups": ("dialog", "add-ups", "Add UPS"),
    "add-node": ("dialog", "add-node", "Add Proxmox"),
    "add-cluster": ("dialog", "add-cluster", "Add cluster"),
    "software-update": ("dialog", "software-update", "Update UPS Control"),
    "edit-network": ("dialog", "edit-network", "Edit network"),
    "edit-ssh": ("dialog", "edit-ssh", "SSH settings"),
    "change-password": ("dialog", "change-password", "Change administrator password"),
    "test-all-ups": ("test", "test_ups_all", "Test all UPS"),
    "test-history": ("history", "testing_history", "View test history"),
}


def ui_menu_validate(items, allowed, required):
    if not isinstance(items, list) or not len(required) <= len(items) <= len(allowed):
        raise ValueError("Invalid menu length.")
    seen = set()
    for item in items:
        if not isinstance(item, dict) or set(item) != {"id", "label"}:
            raise ValueError("Invalid menu entry.")
        key, label = item["id"], item["label"]
        if not isinstance(key, str) or key not in allowed or key in seen:
            raise ValueError("Unknown or duplicate menu destination.")
        if (not isinstance(label, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 &/().+_-]{0,35}", label)
                or label != label.strip()):
            raise ValueError("Invalid menu label.")
        seen.add(key)
    if not set(required) <= seen:
        raise ValueError("Built-in menu destinations must remain accessible.")


def ui_layout_validate(layout):
    if not isinstance(layout, dict) or set(layout) != {"menu", "protection_menu", "settings_menu", "shortcuts"}:
        raise ValueError("Invalid UI layout schema.")
    ui_menu_validate(layout["menu"], UI_PRIMARY_MENU, UI_REQUIRED_MENU)
    ui_menu_validate(layout["protection_menu"], UI_PROTECTION_MENU, UI_PROTECTION_MENU)
    ui_menu_validate(layout["settings_menu"], UI_SETTINGS_MENU, UI_SETTINGS_MENU)
    shortcuts = layout["shortcuts"]
    if not isinstance(shortcuts, dict) or set(shortcuts) - set(UI_REQUIRED_MENU):
        raise ValueError("Unknown shortcut placement.")
    count = 0
    for items in shortcuts.values():
        if (not isinstance(items, list) or len(items) > 5
                or any(not isinstance(k, str) or k not in UI_SHORTCUTS for k in items)
                or len(set(items)) != len(items)):
            raise ValueError("Invalid or duplicate shortcut.")
        count += len(items)
    if count > 18:
        raise ValueError("Too many UI shortcuts.")


def ui_layout_items(theme, section, defaults):
    if theme.get("schema") == 2:
        return [(item["id"], item["label"]) for item in theme["layout"][section]]
    return list(defaults.items())


def ui_primary_nav(theme):
    return ('<nav aria-label="Primary navigation">' + "".join(
        '<a href="#' + key + '" data-nav="' + key + '" aria-label="' + esc(label)
        + '" title="' + esc(label) + '" data-icon="' + UI_PRIMARY_MENU[key][1]
        + '"><span>' + esc(label) + '</span></a>'
        for key, label in ui_layout_items(theme, "menu", {k: UI_PRIMARY_MENU[k][0] for k in UI_REQUIRED_MENU}))
        + '</nav>')


def ui_shortcut_bar(csrf, s, ids):
    if not ids:
        return ""
    out = '<div class="actions ui-shortcuts" aria-label="Quick actions">'
    for key in ids:
        kind, target, label = UI_SHORTCUTS[key]
        if kind == "page":
            out += '<a class="ui-shortcut-link" href="#' + target + '">' + esc(label) + '</a>'
        elif kind == "dialog":
            out += ui_button(label, target)
        elif kind == "test":
            out += local_control(csrf, target, "", label, "secondary", True, not s["ups"])
        elif kind == "history":
            out += form(csrf, target, "", label, "secondary", True)
    return out + '</div>'


def ui_apply_shortcuts(body, csrf, s, theme):
    if theme.get("schema") != 2:
        return body
    for page, ids in theme["layout"]["shortcuts"].items():
        marker = '<div data-page="' + page + '" id="' + page + '">'
        if body.count(marker) == 1:
            body = body.replace(marker, marker + ui_shortcut_bar(csrf, s, ids), 1)
    return body
