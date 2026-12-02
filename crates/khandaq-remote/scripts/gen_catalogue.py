"""Regenerates the third-party parts of the khandaq-remote catalogue.

Usage (from the crate directory, Python 3.10+ with PyYAML):

    python scripts/gen_catalogue.py <rmm_tools.json> <ioc.yaml> <lolrmm-commit> <echap-commit>

Inputs:
  * rmm_tools.json  LOLRMM's generated API file, from
    https://github.com/magicsword-io/LOLRMM/blob/main/website/public/api/rmm_tools.json
    (Apache-2.0, see data/LICENSE-LOLRMM.txt).
  * ioc.yaml        echap's stalkerware indicators, from
    https://github.com/AssoEchap/stalkerware-indicators/blob/master/ioc.yaml
    (CC BY 4.0, see data/NOTICE.md).

Outputs data/lolrmm.json and data/echap.json. data/curated.json is
hand-written and never touched by this script. See scripts/README.md.
"""

import json
import re
import sys
import urllib.parse
from pathlib import Path

import yaml

DATA = Path(__file__).resolve().parent.parent / "data"

# Tools LOLRMM lists that only ever connect *out* (SSH/RDP/VNC clients), sync
# or cloud-storage clients, and utilities. Finding one says nothing about
# whether someone else can reach this machine, so we leave them out.
EXCLUDED_TOOLS = {
    "bitvise ssh client", "chrome ssh extension", "chicken (of the vnc)", "basecamp", "beinsync",
    "devolutions remote desktop manager", "dragondisk", "duplicati", "extraputty", "free ping tool",
    "freerdp", "idrive", "insync", "jollysfastvnc", "kitty", "koofr", "megasync", "mobaxterm",
    "mremoteng", "mstsc.exe (microsoft remote desktop connection)", "multcloud", "nordlocker",
    "putty", "putty tray", "rdcman", "rdclient", "rdpview", "remmina", "remote desktop manager (devolutions)",
    "remote desktop plus", "royal ts", "s3 browser", "securecrt", "smartftp", "smartty", "solar-putty",
    "superputty", "syncthing", "terminals", "winscp", "xshell", "yandex.disk", "zoc",
}

# Echap entries that are not one product: a pentest framework, an
# open-source GPS server, and a catch-all for unnamed samples.
ECHAP_EXCLUDED = {"metasploit", "traccar", "stalkerware"}

TUNNELS = {
    "cloudflare tunnel", "dev tunnels (aka visual studio dev tunnel)", "visual studio dev tunnel",
    "localxpose", "ngrok", "netbird", "pitunnel", "tailscale", "zerotier", "dataplicity", "onionshare",
}

# File names too generic to identify one product, or that are Windows itself.
GENERIC_EXES = {
    "agent.exe", "client.exe", "connect.exe", "dd.exe", "dwm.exe", "era.exe", "explorer.exe",
    "launcher.exe", "level.exe", "mstsc.exe", "msiexec.exe", "ninite.exe", "nvda.exe", "qq.exe",
    "rd.exe", "rdp.exe", "rundll32.exe", "service.exe", "setup.exe", "si.exe", "svchost.exe",
    "update.exe", "updater.exe", "upload.exe", "vncviewer.exe", "filename", "product", "description",
    "originalfilename",
}

# Windows' own services and drivers that some LOLRMM entries list as artifacts.
GENERIC_SERVICES = {
    "bits", "dhcp", "dnscache", "eventlog", "lanmanserver", "lanmanworkstation", "msiserver", "netlogon",
    "remoteregistry", "schedule", "sessionenv", "spooler", "termservice", "umrdpservice", "w32time",
    "winmgmt", "winrm", "wuauserv", "*",
}

# Folders every machine has; as install paths they would match everything.
SYSTEM_DIRS = {
    "c:", "c:\\windows", "c:\\windows\\system32", "c:\\windows\\syswow64", "c:\\windows\\temp",
    "c:\\program files", "c:\\program files (x86)", "c:\\programdata", "c:\\users", "c:\\users\\*",
    "c:\\users\\*\\appdata", "c:\\users\\*\\appdata\\local", "c:\\users\\*\\appdata\\roaming",
    "c:\\users\\*\\appdata\\local\\temp", "%appdata%", "%localappdata%", "%programdata%", "%temp%", "*", "/",
    "/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/usr/lib", "/usr/share", "/opt", "/etc",
    "/etc/systemd/system", "/var", "/var/log", "/var/lib", "/tmp", "/applications",
}

# Ports shared by too much ordinary software to point at one tool.
COMMON_PORTS = {3389, 3478, 5000, 8000, 8080, 8088, 8443, 10000}

GENERIC_DOMAINS = {"user_managed", "github.com", "raw.githubusercontent.com", "objects.githubusercontent.com"}

INSTALLER_HINT = re.compile(r"(setup|install|\.msi$|\.lnk$|\.log$|\.txt$|\.json$|\.ya?ml$|\.ini$|\\downloads\\|\\temp\\)", re.I)
SERVICE_KEY = re.compile(r"\\Services\\([^\\*<>]+)", re.I)


def as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def dedupe(items):
    seen, out = set(), []
    for item in items:
        key = item.lower() if isinstance(item, str) else item
        if item and key not in seen:
            seen.add(key)
            out.append(item)
    return out


def is_exe(name):
    return name.lower().endswith(".exe") and "\\" not in name and "/" not in name


def lolrmm_entry(tool, yaml_files):
    name = tool["Name"].strip()
    details = tool.get("Details") or {}
    artifacts = tool.get("Artifacts") or {}

    exes, paths, products = [], [], []
    for pe in as_list(details.get("PEMetadata")):
        if isinstance(pe, str):
            pe = {"Filename": pe}
        for key in ("Filename", "OriginalFileName"):
            if pe.get(key) and is_exe(pe[key]):
                exes.append(pe[key])
        if pe.get("Product"):
            products.append(pe["Product"].strip())
    for p in as_list(details.get("InstallationPaths")):
        p = p.strip()
        if is_exe(p):
            exes.append(p)
        elif ("\\" in p or p.startswith("/")) and not INSTALLER_HINT.search(p):
            if p.lower().endswith(".exe"):
                exes.append(re.split(r"[\\/]", p)[-1])
                p = re.split(r"[\\/][^\\/]*$", p)[0]
            paths.append(p.rstrip("\\/*").rstrip("\\/"))
    exes = [e for e in dedupe(exes) if e.lower() not in GENERIC_EXES and "<" not in e and not INSTALLER_HINT.search(e)]
    # Placeholders such as "<string ID>" or "<version>" become wildcards.
    paths = [re.sub(r"<[^>]*>", "*", p) for p in dedupe(paths)]
    paths = [
        p for p in paths
        if len(p) > 3
        and "package cache" not in p.lower()
        and p.lower().rstrip("\\/*") not in SYSTEM_DIRS
        and not p.startswith("%")  # environment variables are not expanded at match time
        and not re.search(r"\.(zip|vbs|ps1|bat|cmd)$", p, re.I)
    ]

    services = [e["ServiceName"] for e in as_list(artifacts.get("EventLog")) if e.get("ServiceName")]
    for reg in as_list(artifacts.get("Registry")):
        m = SERVICE_KEY.search(reg.get("Path", ""))
        if m:
            services.append(m.group(1).strip())
    # Placeholders such as "<thumbprint>" and mangled characters become wildcards.
    services = [re.sub(r"<[^>]*>|[^ -~]", "*", s).strip() for s in services]
    services = [s + "*" if s.endswith(("-", "(", "_")) else s for s in services]
    services = [
        s for s in dedupe(services)
        if s.strip("*") and s.lower() not in GENERIC_SERVICES and not s.lower().startswith(("winring0", "windows "))
    ]

    ports, domains = [], []
    for net in as_list(artifacts.get("Network")):
        for port in as_list(net.get("Ports")):
            try:
                port = int(str(port).strip())
            except ValueError:
                continue  # ranges such as "1000-65535" match everything
            if port >= 1024 and port not in COMMON_PORTS:
                ports.append(port)
        for dom in as_list(net.get("Domains")):
            dom = dom.strip().lower()
            if dom and dom not in GENERIC_DOMAINS and " " not in dom and "<" not in dom:
                domains.append(dom)

    website = details.get("Website") or ""
    host = urllib.parse.urlparse(website).hostname or ""
    vendor = host[4:] if host.startswith("www.") else host

    slug = re.sub(r"\s+", "_", name.lower())
    source = yaml_files.get(slug, "https://github.com/magicsword-io/LOLRMM/tree/main/yaml")

    return {
        "name": name,
        "category": "tunnel" if name.lower() in TUNNELS else ("rmm" if tool.get("Category") == "RMM" else "remote_desktop"),
        "vendor": vendor,
        "display_names": dedupe([name] + [p for p in products if len(p) >= 4]),
        "executables": exes,
        "services": services,
        "install_paths": paths,
        "ports": sorted(set(ports)),
        "domains": dedupe(domains),
        "source": source,
    }


def main():
    rmm_path, ioc_path, lolrmm_commit, echap_commit = sys.argv[1:5]
    tools = json.load(open(rmm_path, encoding="utf-8"))

    # Map lowercased yaml stems to their GitHub URL for per-tool source links.
    yaml_files = {}
    tree = Path(rmm_path).with_name("lolrmm_yaml_list.txt")
    if tree.exists():
        for line in tree.read_text(encoding="utf-8").splitlines():
            stem = Path(line).stem.lower()
            yaml_files[stem] = f"https://github.com/magicsword-io/LOLRMM/blob/{lolrmm_commit}/{line}"

    entries = [lolrmm_entry(t, yaml_files) for t in tools if t["Name"].strip().lower() not in EXCLUDED_TOOLS]
    entries.sort(key=lambda e: e["name"].lower())
    out = {
        "source": "LOLRMM (https://lolrmm.io, https://github.com/magicsword-io/LOLRMM)",
        "license": "Apache-2.0",
        "commit": lolrmm_commit,
        "tools": entries,
    }
    (DATA / "lolrmm.json").write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    iocs = yaml.safe_load(open(ioc_path, encoding="utf-8"))
    echap = []
    for app in iocs:
        if app.get("type") != "stalkerware" or app["name"].lower() in ECHAP_EXCLUDED:
            continue
        c2 = app.get("c2") or {}
        domains = dedupe([d.lower() for d in as_list(c2.get("domains"))])
        if not domains:
            continue
        echap.append({
            "name": app["name"],
            "category": "stalkerware",
            "vendor": "",
            "domains": domains,
            "source": f"https://github.com/AssoEchap/stalkerware-indicators/blob/{echap_commit}/ioc.yaml",
        })
    echap.sort(key=lambda e: e["name"].lower())
    out = {
        "source": "Echap stalkerware-indicators (https://github.com/AssoEchap/stalkerware-indicators)",
        "license": "CC-BY-4.0",
        "commit": echap_commit,
        "tools": echap,
    }
    (DATA / "echap.json").write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"lolrmm: {len(entries)} tools, echap: {len(echap)} stalkerware apps")


if __name__ == "__main__":
    main()
