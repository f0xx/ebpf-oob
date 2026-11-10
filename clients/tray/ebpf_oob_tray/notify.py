"""Desktop notifications over the generic session D-Bus interface."""

from ebpf_oob_tray.i18n import translate


def format_record(record, catalog_dir):
    """Return (title, body) for one daemon notice."""
    if record.get("kind") == "status":
        title = translate(catalog_dir, f"status.{record.get('state', 'off')}")
        return title, title
    title = translate(catalog_dir, record.get("band_key") or "severity.warning")
    detail = translate(catalog_dir, record.get("detail_key") or "activity.body")
    body = translate(
        catalog_dir,
        "activity.body",
        detector=record.get("detector", ""),
        pid=record.get("pid", 0),
        comm=record.get("comm", ""),
        confidence=record.get("confidence", 0),
        detail=detail,
    )
    return title, body


def send_popup(title, body):
    """Show one notification. Returns the server id."""
    import dbus

    bus = dbus.SessionBus()
    proxy = bus.get_object(
        "org.freedesktop.Notifications",
        "/org/freedesktop/Notifications",
    )
    interface = dbus.Interface(proxy, "org.freedesktop.Notifications")
    return int(
        interface.Notify(
            "ebpf-oob",
            dbus.UInt32(0),
            "",
            title,
            body,
            [],
            {},
            dbus.Int32(5000),
        )
    )


def deliver(record, catalog_dir):
    """Format one notice and show it."""
    title, body = format_record(record, catalog_dir)
    return send_popup(title, body)
