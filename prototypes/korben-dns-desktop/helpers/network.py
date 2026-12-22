#!/usr/bin/env python3
"""Fixed Linux network helper. Invoked with argument arrays, never a shell."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

LOCAL = ["127.0.0.1", "::1"]
TAILSCALE = ("100.100.100.100", "fd7a:115c:a1e0::53")
# Runs as root: tools come from the system directories, whatever PATH the
# caller (service manager or pkexec) passed down.
ENV = {**os.environ, "LC_ALL": "C", "LANG": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
RESOLV = Path("/etc/resolv.conf")
RESOLVCONF_DIRS = (Path("/run/resolvconf/interface"), Path("/var/run/resolvconf/interface"))
RESOLVED_PIN = Path("/etc/systemd/resolved.conf.d/90-korben-dns.conf")
RESOLVED_POLICY = "# KORBEN DNS: keep local DNS even while the app is stopped\n[Resolve]\nDNS=127.0.0.1 ::1\nFallbackDNS=\nDomains=~.\n"
UNPRIVILEGED_PORT_START = Path("/proc/sys/net/ipv4/ip_unprivileged_port_start")

def parse_unprivileged_port_start(raw):
    try:
        value = int(raw.strip())
        return value if value >= 0 else None
    except (ValueError, AttributeError):
        return None

def unprivileged_dns_port_exposed():
    try:
        value = parse_unprivileged_port_start(UNPRIVILEGED_PORT_START.read_text())
    except OSError:
        return False
    return value is not None and value <= 53

def pin_resolved():
    # resolvectl link settings are transient. This owned drop-in also keeps
    # public lookups local after a reboot without running a DNS daemon at boot.
    if RESOLVED_PIN.exists():
        if RESOLVED_PIN.read_text() != RESOLVED_POLICY:
            return  # A deliberate administrator edit is not overwritten.
        return
    RESOLVED_PIN.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w', dir=RESOLVED_PIN.parent, delete=False) as file:
        file.write(RESOLVED_POLICY)
        temporary = Path(file.name)
    temporary.chmod(0o644)
    temporary.replace(RESOLVED_PIN)

def run(*args, input=None, check=True):
    result = subprocess.run(args, input=input, text=True, capture_output=True, timeout=8, env=ENV)
    if check and result.returncode:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip() or f"{args[0]} failed")
    return result.stdout.strip()

def ip_bin():
    return "/usr/sbin/ip" if Path("/usr/sbin/ip").exists() else "/usr/bin/ip"

def canonical_ip(value):
    try:
        return str(ipaddress.ip_address(value.split("%", 1)[0].strip()))
    except (ValueError, AttributeError):
        return None

def links():
    result = []
    for link in json.loads(run(ip_bin(), "-j", "address", "show")):
        name = link["ifname"]
        # A hardware/virtio device, never loopback, a tunnel, bridge or VPN.
        if not Path("/sys/class/net", name, "device").exists() or "UP" not in link.get("flags", []):
            continue
        result.append(link)
    return result

def wireguard_links():
    found = []
    raw = run(ip_bin(), "-j", "-d", "link", "show", check=False)
    if raw:
        try:
            for link in json.loads(raw):
                name = link.get("ifname")
                if name and "UP" in link.get("flags", []) and link.get("linkinfo", {}).get("info_kind") == "wireguard":
                    found.append(name)
        except ValueError:
            pass
    if shutil.which("nmcli") and run("nmcli", "-t", "-f", "RUNNING", "general", check=False) == "running":
        for line in run("nmcli", "-t", "-f", "TYPE,DEVICE", "connection", "show", "--active", check=False).splitlines():
            kind, _, device = line.partition(":")
            device = device.strip()
            if kind == "wireguard" and device and device != "--":
                found.append(device)
    return list(dict.fromkeys(found))

def nm_device_dns(interface):
    result = set()
    for line in run("nmcli", "-t", "-f", "IP4.DNS,IP6.DNS", "device", "show", interface, check=False).splitlines():
        if ":" not in line:
            continue
        address = canonical_ip(line.split(":", 1)[1].replace("\\:", ":"))
        if address:
            result.add(address)
    return result

def resolvconf_interface_dns(interface):
    result = set()
    for directory in RESOLVCONF_DIRS:
        if not directory.is_dir():
            continue
        try:
            entries = list(directory.iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.name != interface and not entry.name.startswith(interface + "."):
                continue
            try:
                text = entry.read_text()
            except OSError:
                continue
            for line in text.splitlines():
                fields = line.split()
                if len(fields) >= 2 and fields[0] == "nameserver":
                    address = canonical_ip(fields[1])
                    if address:
                        result.add(address)
    return result

def link_values(command):
    result = {}
    for line in run("resolvectl", command).splitlines():
        match = re.match(r"Link \d+ \(([^)]+)\):\s*(.*)", line)
        if match: result[match[1]] = match[2].split()
        elif line.startswith("Global:"): result["global"] = line.split(":", 1)[1].split()
    return result

def resolved_default_links():
    dns, domains, defaults = (link_values(k) for k in ("dns", "domain", "default-route"))
    chosen = [key for key in dns if "~." in domains.get(key, [])]
    if not chosen:
        chosen = [key for key in dns if key == "global" or "yes" in defaults.get(key, [])]
    return dns, chosen

def netbird_links():
    found = []
    raw = run(ip_bin(), "-j", "-d", "link", "show", check=False)
    if raw:
        try:
            for link in json.loads(raw):
                name = link.get("ifname")
                kind = link.get("linkinfo", {}).get("info_kind")
                if name and "UP" in link.get("flags", []) and (name == "wt0" or (name.startswith("wt") and kind in ("wireguard", "tun"))):
                    found.append(name)
        except ValueError:
            pass
    return list(dict.fromkeys(found))

def interface_networks(interface):
    nets = []
    raw = run(ip_bin(), "-j", "address", "show", "dev", interface, check=False)
    if not raw:
        return nets
    try:
        for link in json.loads(raw):
            for addr in link.get("addr_info", []):
                local = addr.get("local")
                prefix = addr.get("prefixlen")
                if local is not None and prefix is not None:
                    try:
                        nets.append(ipaddress.ip_network(f"{local}/{prefix}", strict=False))
                    except ValueError:
                        pass
    except ValueError:
        pass
    return nets

def resolv_file_text():
    try:
        return RESOLV.read_text()
    except OSError:
        return ""

def has_netbird_resolv_marker(text):
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#") and "netbird" in stripped.lower():
            return True
    return False

def resolv_file_servers():
    values = []
    for line in RESOLV.read_text().splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] == "nameserver": values.append(fields[1])
    return list(dict.fromkeys(values))

def servers():
    if shutil.which("resolvectl") and run("systemctl", "is-active", "systemd-resolved", check=False) == "active":
        dns, chosen = resolved_default_links()
        return list(dict.fromkeys(value for key in chosen for value in dns[key]))
    return resolv_file_servers()

def route_info():
    wg_dns = set()
    netbird = False
    if shutil.which("resolvectl") and run("systemctl", "is-active", "systemd-resolved", check=False) == "active":
        dns_map, chosen = resolved_default_links()
        dns = list(dict.fromkeys(value for key in chosen for value in dns_map[key]))
        if any(v not in LOCAL and v not in TAILSCALE for v in dns):
            wg = set(wireguard_links())
            nb = set(netbird_links())
            for key in chosen:
                if key in wg or key in nb:
                    for value in dns_map.get(key, []):
                        address = canonical_ip(value)
                        if address:
                            wg_dns.add(address)
                    if key in nb:
                        netbird = True
    else:
        resolv_text = resolv_file_text()
        dns = resolv_file_servers()
        non_local = [v for v in dns if v not in LOCAL and v not in TAILSCALE]
        if non_local:
            nb_marker = has_netbird_resolv_marker(resolv_text)
            nb_ifaces = netbird_links()
            wg = list(dict.fromkeys(wireguard_links() + nb_ifaces))
            if nb_marker:
                netbird = True
            if wg:
                nm = shutil.which("nmcli") and run("nmcli", "-t", "-f", "RUNNING", "general", check=False) == "running"
                wg_nets = []
                nb_nets = []
                for interface in wg:
                    if nm:
                        wg_dns.update(nm_device_dns(interface))
                    wg_dns.update(resolvconf_interface_dns(interface))
                    nets = interface_networks(interface)
                    wg_nets.extend(nets)
                    if interface in nb_ifaces:
                        nb_nets.extend(nets)
                cgnat = ipaddress.ip_network("100.64.0.0/10")
                loopback_v4 = ipaddress.ip_network("127.0.0.0/8")
                for server in non_local:
                    addr_str = canonical_ip(server)
                    if not addr_str:
                        continue
                    try:
                        ip_obj = ipaddress.ip_address(addr_str)
                    except ValueError:
                        continue
                    in_wg_net = any(ip_obj.version == n.version and ip_obj in n for n in wg_nets)
                    in_nb_net = any(ip_obj.version == n.version and ip_obj in n for n in nb_nets)
                    is_local_stub = ip_obj.version == 4 and ip_obj in loopback_v4
                    if nb_marker or in_wg_net or (nb_ifaces and (in_nb_net or is_local_stub or (ip_obj.version == 4 and ip_obj in cgnat))):
                        wg_dns.add(addr_str)
                        if nb_marker or nb_ifaces:
                            netbird = True
            elif nb_marker:
                for server in non_local:
                    addr_str = canonical_ip(server)
                    if addr_str:
                        wg_dns.add(addr_str)
    tailscale = any(v in TAILSCALE for v in dns)
    wg_active = [v for v in dns if v not in LOCAL and v not in TAILSCALE and canonical_ip(v) in wg_dns]
    wg_override = bool(wg_active) and not tailscale
    info = {
        "local_default": bool(dns) and all(v in LOCAL for v in dns),
        "tailscale_override": tailscale,
        "wireguard_override": wg_override,
        "wireguard_conflict": wg_override and any(v in LOCAL for v in dns),
        "default_servers": dns,
    }
    if netbird and not tailscale and not info["local_default"]:
        info["netbird_override"] = True
    return info

def inspect():
    lan = []
    for link in links():
        for addr in link.get("addr_info", []):
            if addr.get("family") != "inet": continue
            ip = ipaddress.ip_interface(f"{addr['local']}/{addr['prefixlen']}")
            private = [ipaddress.ip_network(v) for v in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
            if not any(ip.network.subnet_of(block) for block in private): continue
            lan.append({"interface": link["ifname"], "address": str(ip.ip), "prefix": ip.network.prefixlen})
    return {"lan": lan[:8], "unprivileged_port_exposed": unprivileged_dns_port_exposed(), "route": route_info()}

def save(path, data):
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix="network-")
    try:
        with os.fdopen(fd, "w") as file: json.dump(data, file); file.flush(); os.fsync(file.fileno())
        os.replace(temporary, path)
    finally:
        if Path(temporary).exists(): os.unlink(temporary)

def nm_get(uuid, key): return run("nmcli", "--escape", "no", "--get-values", key, "connection", "show", uuid)

def routing_domains(record):
    # "~." routes every name to this link; DHCP search domains stay usable.
    return [d for d in record["domains"] if d != "~."] + ["~."]

def apply_resolved_global(name):
    # On older systemd-resolved (e.g. systemd 249 / Ubuntu 22.04) paired with
    # systemd-networkd DHCP, `resolvectl dns <link>` appends to DHCP DNS instead
    # of replacing it. Activate the global drop-in and remove default-route from
    # the link so all public queries route exclusively to 127.0.0.1 / ::1.
    pin_resolved()
    if (set(link_values("dns").get("global", [])) != set(LOCAL) or
            "~." not in link_values("domain").get("global", [])):
        run("systemctl", "restart", "systemd-resolved")
    run("resolvectl", "revert", name, check=False)
    run("resolvectl", "default-route", name, "no")

def apply_resolved(name, record):
    run("resolvectl", "dns", name, *LOCAL)
    if set(link_values("dns").get(name, [])) != set(LOCAL):
        record["global_override"] = True
        apply_resolved_global(name)
        return
    record.pop("global_override", None)
    run("resolvectl", "domain", name, *routing_domains(record))
    run("resolvectl", "default-route", name, "yes")

def has_resolvconf():
    path = shutil.which("resolvconf")
    if not path:
        return False
    # systemd-resolved ships a /sbin/resolvconf -> /usr/bin/resolvectl
    # compatibility symlink that fails whenever systemd-resolved is inactive.
    try:
        return Path(path).resolve().name != "resolvectl"
    except OSError:
        return False

def activate(state):
    """Points the system at the local resolver.

    The service calls this at start and every ten seconds. A value KORBEN DNS
    applied and someone changed since (the user, an administrator, a VPN
    client) is left alone: an automatic pass never overrides a deliberate
    change. Only explicit restoration removes the snapshot. systemd-resolved runtime
    settings are the exception: the network manager rewrites them on every
    lease renewal, so they are re-applied.
    """
    snapshot = state / "network.json"
    before = json.loads(snapshot.read_text()) if snapshot.exists() else None
    if before:
        if before["provider"] == "resolved":
            reapplied = False
            current, domains, defaults = (link_values(k) for k in ("dns", "domain", "default-route"))
            pin_resolved()
            for link in links():
                name = link["ifname"]
                record = next((r for r in before["records"] if r["interface"] == name), None)
                changed = record is None
                if record is None:
                    record = {"interface": name, "dns": current.get(name, []), "domains": domains.get(name, []), "default": defaults.get(name, ["no"])[0]}
                    before["records"].append(record)
                elif record.get("global_override"):
                    if (set(current.get("global", [])) == set(LOCAL) and
                            "~." in domains.get("global", []) and
                            defaults.get(name) == ["no"]):
                        continue
                    apply_resolved_global(name)
                    reapplied = True
                    continue
                else:
                    # Values reset by the network manager become what restore brings back.
                    if set(current.get(name, [])) != set(LOCAL) and record["dns"] != current.get(name, []):
                        record["dns"] = current.get(name, []); changed = True
                    if "~." not in domains.get(name, []) and record["domains"] != domains.get(name, []):
                        record["domains"] = domains.get(name, []); changed = True
                    if defaults.get(name) != ["yes"] and record["default"] != defaults.get(name, ["no"])[0]:
                        record["default"] = defaults.get(name, ["no"])[0]; changed = True
                if changed: save(snapshot, before)
                if set(current.get(name, [])) == set(LOCAL) and domains.get(name, []) == routing_domains(record) and defaults.get(name) == ["yes"]: continue
                apply_resolved(name, record)
                if record.get("global_override"): save(snapshot, before)
                reapplied = True
            return {"applied": True, "changed": reapplied}
        if before["provider"] == "file":
            return {"applied": RESOLV.read_text() == before["applied"]}
        if before["provider"] == "resolvconf":
            run("resolvconf", "-a", "lo.korben-dns", input="nameserver 127.0.0.1\nnameserver ::1\n")
            return {"applied": True, "changed": True}
    records = [] if not before else before["records"]
    nm = shutil.which("nmcli") and run("nmcli", "-t", "-f", "RUNNING", "general", check=False) == "running"
    if before and not nm:
        # NetworkManager is restarting. Its profiles keep the values applied,
        # and only it can restore them: no other provider takes the snapshot.
        return {"applied": False}
    active_links = None
    if nm:
        kept = 0
        changed = False
        active_links = links()
        for link in active_links:
            name = link["ifname"]
            uuid = run("nmcli", "-g", "GENERAL.CON-UUID", "device", "show", name)
            if not re.fullmatch(r"[a-fA-F0-9-]{36}", uuid): continue
            keys = ["ipv4.dns", "ipv4.ignore-auto-dns"]
            ipv6 = nm_get(uuid, "ipv6.method") not in ("disabled", "ignore")
            if ipv6: keys += ["ipv6.dns", "ipv6.ignore-auto-dns"]
            existing = next((r for r in records if r["id"] == uuid), None)
            if existing is not None:
                values = {key: nm_get(uuid, key) for key in existing["applied"]}
                # Ours and intact, or changed by someone since: nothing to do.
                if any(value != existing["applied"][key] for key, value in values.items()): kept += 1
                continue
            existing = {"id": uuid, "interface": name, "before": {key: nm_get(uuid, key) for key in keys}, "applied": {"ipv4.dns": "127.0.0.1", "ipv4.ignore-auto-dns": "yes"}}
            if ipv6: existing["applied"].update({"ipv6.dns": "::1", "ipv6.ignore-auto-dns": "yes"})
            records.append(existing)
            save(snapshot, {"provider": "nm", "records": records})
            arguments = [value for pair in existing["applied"].items() for value in pair]
            run("nmcli", "connection", "modify", uuid, *arguments)
            run("nmcli", "device", "reapply", name)
            changed = True
        if records:
            return {"applied": True, "kept_changes": kept, "changed": changed}
        if before or not active_links:
            raise RuntimeError("No active physical network connection was found")
    if shutil.which("resolvectl") and run("systemctl", "is-active", "systemd-resolved", check=False) == "active":
        dns, domains, defaults = (link_values(k) for k in ("dns", "domain", "default-route"))
        for link in (active_links if active_links is not None else links()):
            name = link["ifname"]
            records.append({"interface": name, "dns": dns.get(name, []), "domains": domains.get(name, []), "default": defaults.get(name, ["no"])[0]})
        if not records: raise RuntimeError("No active physical network connection was found")
        save(snapshot, {"provider": "resolved", "records": records})
        pin_resolved()
        for record in records:
            apply_resolved(record["interface"], record)
        if any(record.get("global_override") for record in records):
            save(snapshot, {"provider": "resolved", "records": records})
    elif nm:
        raise RuntimeError("No active physical network connection was found")
    elif has_resolvconf():
        save(snapshot, {"provider": "resolvconf", "records": []})
        try:
            run("resolvconf", "-a", "lo.korben-dns", input="nameserver 127.0.0.1\nnameserver ::1\n")
        except Exception:
            snapshot.unlink(missing_ok=True)
            raise
    else:
        path = RESOLV
        if path.is_symlink(): raise RuntimeError("The system resolver is managed by an unsupported network service")
        contents = path.read_text(); applied = "# KORBEN DNS\nnameserver 127.0.0.1\nnameserver ::1\n"
        save(snapshot, {"provider": "file", "before": contents, "applied": applied})
        path.write_text(applied)
    return {"applied": True, "changed": True}

def stop(state):
    """Restore previous system DNS settings and close LAN firewall rules."""
    restore(state)
    result = {"stopped": True, "dns_kept": False, "restored": True}
    if unprivileged_dns_port_exposed():
        result["unprivileged_port_exposed"] = True
    return result

def restore_nm(snapshot, data):
    if not shutil.which("nmcli") or run("nmcli", "-t", "-f", "RUNNING", "general", check=False) != "running":
        raise RuntimeError("NetworkManager is not running: the previous DNS settings cannot be restored yet")
    profiles = set(run("nmcli", "-g", "UUID", "connection", "show").splitlines())
    if not profiles and data["records"]:
        raise RuntimeError("NetworkManager did not return a list of profiles; retry restoration")
    for record in data["records"]:
        uuid = record["id"]
        if uuid not in profiles: continue
        pending = record.get("restoring", {})
        current = {key: nm_get(uuid, key) for key in record["applied"]}
        changes = {}
        for family in ("ipv4", "ipv6"):
            dns = family + ".dns"
            if dns not in current: continue
            if current[dns] == record["applied"][dns]:
                for key, value in current.items():
                    if key.startswith(family + ".") and value == record["applied"][key] and value != record["before"][key]:
                        changes[key] = record["before"][key]
            elif current[dns] != record["before"][dns]:
                pending = {key: value for key, value in pending.items() if not key.startswith(family + ".")}
        if changes:
            pending.update(changes)
            record["restoring"] = pending
            save(snapshot, data)
            run("nmcli", "connection", "modify", uuid, *(value for pair in changes.items() for value in pair))
        if not pending: continue
        if any(nm_get(uuid, key) != value for key, value in pending.items()):
            raise RuntimeError("NetworkManager did not confirm the restored DNS settings")
        for link in links():
            name = link["ifname"]
            if run("nmcli", "-g", "GENERAL.CON-UUID", "device", "show", name) == uuid:
                run("nmcli", "device", "reapply", name)
        record.pop("restoring", None)
        save(snapshot, data)

def restore_resolved(data):
    if not shutil.which("resolvectl") or run("systemctl", "is-active", "systemd-resolved", check=False) != "active":
        raise RuntimeError("systemd-resolved is unavailable; retry restoration when it is running")
    active = {link["ifname"] for link in links()}
    for record in data["records"]:
        name = record["interface"]
        if name not in active: continue
        if record.get("global_override"):
            current_default = link_values("default-route").get(name)
            if current_default == ["no"] and record["default"] != "no":
                run("resolvectl", "default-route", name, record["default"])
                if link_values("default-route").get(name) != [record["default"]]:
                    raise RuntimeError("systemd-resolved did not confirm the restored default-route")
            continue
        for key, applied, previous in (
            ("dns", LOCAL, record["dns"]),
            ("domain", routing_domains(record), record["domains"]),
            ("default-route", ["yes"], [record["default"]]),
        ):
            current = link_values(key).get(name)
            if current is None:
                raise RuntimeError("Cannot confirm the active link's DNS settings")
            owned = set(current) == set(applied) if key == "dns" else current == applied
            if not owned or current == previous: continue
            run("resolvectl", key, name, *(previous or [""]))
            if link_values(key).get(name) != previous:
                raise RuntimeError("systemd-resolved did not confirm the restored DNS settings")

def remove_owned_policy():
    if RESOLVED_PIN.exists() and RESOLVED_PIN.read_text() == RESOLVED_POLICY:
        loaded = (shutil.which("resolvectl") and
                  run("systemctl", "is-active", "systemd-resolved", check=False) == "active" and
                  set(LOCAL).issubset(link_values("dns").get("global", [])))
        RESOLVED_PIN.unlink()
        if loaded:
            try:
                run("systemctl", "restart", "systemd-resolved")
                if set(LOCAL).issubset(link_values("dns").get("global", [])):
                    raise RuntimeError("Local DNS policy is still active; retry restoration")
            except Exception:
                pin_resolved()
                raise

def restore(state):
    clear_firewall(state)
    # Explicit administrator recovery, or automatic stop on hosts where
    # ip_unprivileged_port_start <= 53 exposes localhost:53 when idle.
    snapshot = state / "network.json"
    if not snapshot.exists():
        remove_owned_policy()
        return {"restored": True}
    data = json.loads(snapshot.read_text())
    if data["provider"] == "nm": restore_nm(snapshot, data)
    elif data["provider"] == "resolved": restore_resolved(data)
    elif data["provider"] == "resolvconf": run("resolvconf", "-d", "lo.korben-dns")
    elif data["provider"] == "file":
        path = RESOLV
        if not path.is_symlink() and path.read_text() == data["applied"]:
            path.write_text(data["before"])
            if path.read_text() != data["before"]: raise RuntimeError("DNS file restoration not confirmed")
    else: raise RuntimeError("Unknown DNS provider; recovery snapshot retained")
    remove_owned_policy()
    snapshot.unlink()
    return {"restored": True}

def clear_firewall(state):
    record = state / "firewall.json"
    if record.exists():
        for command in json.loads(record.read_text()): run(*command, check=False)
        record.unlink()

def firewall(state):
    clear_firewall(state)
    record = state / "firewall.json"
    if not json.loads((state / "preferences.json").read_text())["share_lan"]: return {"firewall": True}
    undo = []
    for address in inspect()["lan"]:
        network = str(ipaddress.ip_interface(f"{address['address']}/{address['prefix']}").network)
        for protocol in ("udp", "tcp"):
            if shutil.which("firewall-cmd") and run("firewall-cmd", "--state", check=False) == "running":
                zone = run("firewall-cmd", "--get-zone-of-interface", address["interface"])
                if not zone: zone = run("firewall-cmd", "--get-default-zone")
                rule = f'rule family="ipv4" source address="{network}" destination address="{address["address"]}" port port="53" protocol="{protocol}" accept'
                run("firewall-cmd", "--zone", zone, "--add-rich-rule", rule)
                undo.append(["firewall-cmd", "--zone", zone, "--remove-rich-rule", rule]); save(record, undo)
            elif shutil.which("ufw") and "Status: active" in run("ufw", "status", check=False):
                rule = ["allow", "in", "on", address["interface"], "proto", protocol, "from", network, "to", address["address"], "port", "53", "comment", "KORBEN DNS"]
                run("ufw", *rule); undo.append(["ufw", "--force", "delete", *rule]); save(record, undo)
    save(record, undo)
    return {"firewall": True}

if __name__ == "__main__":
    parser = argparse.ArgumentParser(); parser.add_argument("action", choices=["inspect", "activate", "restore", "firewall", "stop"]); parser.add_argument("--state", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.action != "inspect" and os.geteuid() != 0: raise RuntimeError("Administrator authorization is required")
        print(json.dumps(inspect() if args.action == "inspect" else (activate(args.state) if args.action == "activate" else (firewall(args.state) if args.action == "firewall" else (stop(args.state) if args.action == "stop" else restore(args.state))))))
    except Exception as error:
        print(str(error), file=__import__("sys").stderr); raise SystemExit(1)
