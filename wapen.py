#!/usr/bin/env python3
# Sentinel - Founder: Mr Umar
"""Sentinel: defensive network scanner with vulnerability report (single file).

Only scan networks you own or have written permission to test.

Install once (Kali / Ubuntu), then use the command `sentinel` from anywhere:
    sudo python3 sentinel.py --install

Scan (nmap style flags):
    sentinel -k YOURKEY 192.168.1.0/24              # scan network, default ports
    sentinel -k YOURKEY 192.168.1.5 -p 22,80,443    # chosen ports
    sentinel -k YOURKEY 192.168.1.0/24 -p- --ai -o report.md

Control panel (admin password, menu to issue/revoke keys):
    sentinel --panel

Key management (owner only, asks the admin password):
    sentinel --issue-key rahul --days 30 --email rahul@example.com
    sentinel --list-keys
    sentinel --revoke rahul
    sentinel --selftest

Config lives in ~/.sentinel/ (keys.json, scope.txt, logs). No need to edit files:
    sentinel --add-scope 192.168.1.0/24
    sentinel --show-scope

Optional env vars: SENTINEL_KEY, NVD_API_KEY, ANTHROPIC_API_KEY, SENTINEL_AI_MODEL
"""
import argparse, getpass, hashlib, hmac, ipaddress, json, os, secrets
import shutil, subprocess, sys, time
import xml.etree.ElementTree as ET

try:
    import requests
except ImportError:
    requests = None

HOME_DIR = os.environ.get("SENTINEL_HOME", os.path.join(os.path.expanduser("~"), ".sentinel"))
KEYS_PATH = os.path.join(HOME_DIR, "keys.json")
SCOPE_PATH = os.path.join(HOME_DIR, "scope.txt")
LOG_FILE = os.environ.get("SENTINEL_LOG", os.path.join(HOME_DIR, "sentinel_scans.log"))


def ensure_home():
    os.makedirs(HOME_DIR, mode=0o700, exist_ok=True)
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}


# ---------------------------------------------------------------- access
def hash_key(key):
    return hashlib.sha256(key.encode()).hexdigest()


def _load_keys(path):
    if not os.path.exists(path):
        return {}
    with open(path) as f:
        return json.load(f)


def _save_keys(data, path):
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _normalize(entry):
    """Old format was a bare hash string. New format is a dict."""
    if isinstance(entry, str):
        return {"hash": entry, "expires": None, "revoked": False}
    return entry


def check_access_key(key, keys_file, now=None):
    """Returns (owner, None) if allowed, else (None, reason)."""
    if not key:
        return None, "no key given"
    try:
        allowed = _load_keys(keys_file)
    except (OSError, ValueError):
        return None, "keys file unreadable"
    given = hash_key(key)
    found, entry = None, None
    for owner, raw in allowed.items():
        e = _normalize(raw)
        if hmac.compare_digest(given, e["hash"]):
            found, entry = owner, e
    if not found:
        return None, "invalid key"
    if entry.get("revoked"):
        return None, "key revoked"
    exp = entry.get("expires")
    if exp:
        today = now or time.strftime("%Y-%m-%d")
        if today > exp:
            return None, "key expired on " + exp
    return found, None


def issue_key(name, path=None, days=30, applicant_email=""):
    path = path or KEYS_PATH
    data = _load_keys(path)
    key = secrets.token_urlsafe(24)
    expires = None
    if days:
        expires = time.strftime("%Y-%m-%d", time.localtime(time.time() + days * 86400))
    data[name] = {"hash": hash_key(key), "issued": time.strftime("%Y-%m-%d"),
                  "expires": expires, "revoked": False, "email": applicant_email}
    _save_keys(data, path)
    return key, expires


def revoke_key(name, path=None):
    path = path or KEYS_PATH
    data = _load_keys(path)
    if name not in data:
        return False
    entry = _normalize(data[name])
    entry["revoked"] = True
    data[name] = entry
    _save_keys(data, path)
    return True


def list_keys(path=None):
    path = path or KEYS_PATH
    rows = []
    for name, raw in _load_keys(path).items():
        e = _normalize(raw)
        status = "revoked" if e.get("revoked") else (
            "expired" if e.get("expires") and time.strftime("%Y-%m-%d") > e["expires"] else "active")
        rows.append((name, status, e.get("issued") or "-", e.get("expires") or "never",
                     e.get("email") or "-"))
    return rows


def load_scope(scope_file):
    nets = []
    with open(scope_file) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                nets.append(ipaddress.ip_network(line, strict=False))
    return nets


def add_scope(cidr, path=None):
    path = path or SCOPE_PATH
    ipaddress.ip_network(cidr, strict=False)
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    with open(path, "a") as f:
        f.write(cidr + "\n")


def target_in_scope(target, scope):
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return False
    return any(net.version == s.version and net.subnet_of(s) for s in scope)


def log_scan(owner, target, note=""):
    d = os.path.dirname(LOG_FILE)
    if d:
        os.makedirs(d, exist_ok=True)
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps({"time": time.strftime("%Y-%m-%d %H:%M:%S"),
                            "owner": owner, "target": target, "note": note}) + "\n")


# ---------------------------------------------------------------- nmap
def run_nmap(target, ports=None, timeout=900):
    if not shutil.which("nmap"):
        raise RuntimeError("nmap is not installed (sudo apt install nmap)")
    cmd = ["nmap", "-sV", "-oX", "-"]
    if ports:
        cmd += ["-p", ports]
    cmd.append(target)
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError("nmap failed: " + res.stderr.strip())
    return res.stdout


def parse_nmap_xml(xml_text):
    root = ET.fromstring(xml_text)
    hosts = []
    for h in root.findall("host"):
        st = h.find("status")
        if st is not None and st.get("state") != "up":
            continue
        addr = h.find("address[@addrtype='ipv4']")
        if addr is None:
            addr = h.find("address")
        if addr is None:
            continue
        hn = h.find("hostnames/hostname")
        host = {"ip": addr.get("addr"),
                "hostname": hn.get("name") if hn is not None else "",
                "services": []}
        for p in h.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            cpe = svc.find("cpe") if svc is not None else None
            host["services"].append({
                "port": int(p.get("portid")),
                "proto": p.get("protocol"),
                "name": svc.get("name", "") if svc is not None else "",
                "product": svc.get("product", "") if svc is not None else "",
                "version": svc.get("version", "") if svc is not None else "",
                "cpe": cpe.text if cpe is not None else "",
            })
        hosts.append(host)
    return hosts


# ---------------------------------------------------------------- vulnerabilities
def cpe_to_search(cpe):
    """nmap style cpe:/a:vendor:product:version -> cpe:2.3 string for NVD."""
    if cpe.startswith("cpe:/"):
        parts = cpe[5:].split(":")
        parts += ["*"] * (11 - len(parts))
        return "cpe:2.3:" + ":".join(parts[:11])
    return cpe


def _fixed_versions(cve):
    """Collect 'fixed before' versions from NVD configuration data."""
    fixed = []
    def walk(nodes):
        for n in nodes:
            for m in n.get("cpeMatch", []):
                v = m.get("versionEndExcluding")
                if v and v not in fixed:
                    fixed.append(v)
            walk(n.get("nodes", []))
    for cfg in cve.get("configurations", []):
        walk(cfg.get("nodes", []))
    return fixed[:3]


def parse_nvd(data):
    out = []
    for item in data.get("vulnerabilities", []):
        c = item.get("cve", {})
        desc = next((d["value"] for d in c.get("descriptions", [])
                     if d.get("lang") == "en"), "")
        score, sev = None, "UNKNOWN"
        metrics = c.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                m = metrics[key][0]
                cv = m.get("cvssData", {})
                score = cv.get("baseScore")
                sev = (cv.get("baseSeverity") or m.get("baseSeverity") or "UNKNOWN").upper()
                break
        out.append({"id": c.get("id", ""), "score": score, "severity": sev,
                    "description": desc[:300], "fixed_in": _fixed_versions(c)})
    out.sort(key=lambda v: (SEV_ORDER.get(v["severity"], 4), -(v["score"] or 0)))
    return out


def nvd_lookup(cpe, api_key=None, limit=10):
    if requests is None:
        raise RuntimeError("requests missing (pip install requests)")
    headers = {"apiKey": api_key} if api_key else {}
    r = requests.get(NVD_URL, params={"cpeName": cpe_to_search(cpe), "resultsPerPage": 50},
                     headers=headers, timeout=30)
    r.raise_for_status()
    return parse_nvd(r.json())[:limit]


def audit(hosts, api_key=None, lookup=None, delay=None):
    lookup = lookup or nvd_lookup
    if delay is None:
        delay = 0.7 if api_key else 6.5
    for h in hosts:
        for s in h["services"]:
            s["vulns"] = []
            s["lookup_error"] = ""
            if not s.get("cpe") or not s.get("version"):
                continue
            try:
                s["vulns"] = lookup(s["cpe"], api_key)
            except Exception as e:
                s["lookup_error"] = str(e)[:120]
            time.sleep(delay)
    return hosts


def worst(service):
    if not service.get("vulns"):
        return 5
    return min(SEV_ORDER.get(v["severity"], 4) for v in service["vulns"])


def ai_explain(service, api_key=None, model=None, post=None):
    """Optional AI explanation. Returns '' if key/model not set."""
    api_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
    model = model or os.environ.get("SENTINEL_AI_MODEL", "")
    if not api_key or not model or not service.get("vulns"):
        return ""
    if post is None:
        if requests is None:
            return "(AI explanation unavailable: requests missing)"
        post = requests.post
    cves = ", ".join(v["id"] for v in service["vulns"][:5])
    prompt = ("Service: %s %s on port %s. Known CVEs: %s. In simple language, "
              "explain the risk and give concrete defensive fix steps "
              "(upgrade version, config hardening). Under 120 words."
              % (service["product"], service["version"], service["port"], cves))
    try:
        r = post("https://api.anthropic.com/v1/messages",
                 headers={"x-api-key": api_key, "anthropic-version": "2023-06-01",
                          "content-type": "application/json"},
                 json={"model": model, "max_tokens": 400,
                       "messages": [{"role": "user", "content": prompt}]},
                 timeout=60)
        r.raise_for_status()
        return r.json()["content"][0]["text"].strip()
    except Exception as e:
        return "(AI explanation unavailable: %s)" % str(e)[:80]


FIX_CMDS = {
    "openssh": "sudo apt update && sudo apt install --only-upgrade openssh-server",
    "nginx": "sudo apt update && sudo apt install --only-upgrade nginx",
    "apache": "sudo apt update && sudo apt install --only-upgrade apache2",
    "http_server": "sudo apt update && sudo apt install --only-upgrade apache2",
    "mysql": "sudo apt update && sudo apt install --only-upgrade mysql-server",
    "mariadb": "sudo apt update && sudo apt install --only-upgrade mariadb-server",
    "postgresql": "sudo apt update && sudo apt install --only-upgrade postgresql",
    "vsftpd": "sudo apt update && sudo apt install --only-upgrade vsftpd",
    "proftpd": "sudo apt update && sudo apt install --only-upgrade proftpd-basic",
    "samba": "sudo apt update && sudo apt install --only-upgrade samba",
    "bind": "sudo apt update && sudo apt install --only-upgrade bind9",
    "dovecot": "sudo apt update && sudo apt install --only-upgrade dovecot-core",
    "exim": "sudo apt update && sudo apt install --only-upgrade exim4",
    "postfix": "sudo apt update && sudo apt install --only-upgrade postfix",
}


def fix_command(service):
    text = ("%s %s %s" % (service.get("product", ""), service.get("name", ""),
                           service.get("cpe", ""))).lower()
    for key, cmd in FIX_CMDS.items():
        if key in text:
            return cmd
    return ""


def build_report(hosts, explain=None):
    lines = ["# Network audit report", "", "Sentinel by Mr Umar (Founder)", "",
             "Hosts scanned: %d" % len(hosts), ""]
    counts = {k: 0 for k in SEV_ORDER}
    for h in hosts:
        for s in h["services"]:
            for v in s.get("vulns", []):
                counts[v["severity"]] = counts.get(v["severity"], 0) + 1
    summary = ", ".join("%s %d" % (k.title(), counts[k]) for k in SEV_ORDER if counts[k])
    lines += ["Findings: " + (summary or "none"), ""]
    for h in sorted(hosts, key=lambda h: min([worst(s) for s in h["services"]] or [9])):
        name = h["ip"] + (" (%s)" % h["hostname"] if h["hostname"] else "")
        lines += ["## " + name, ""]
        if not h["services"]:
            lines += ["No open ports found.", ""]
            continue
        for s in sorted(h["services"], key=worst):
            title = "%s/%s %s %s %s" % (s["port"], s["proto"], s["name"],
                                        s["product"], s["version"])
            lines.append("### " + title.strip())
            if s.get("lookup_error"):
                lines.append("Lookup error: " + s["lookup_error"])
            if not s.get("vulns") and not s.get("lookup_error"):
                lines.append("No known CVEs found for this version."
                             if s.get("cpe") and s.get("version")
                             else "No version info; could not check.")
            for v in s.get("vulns", []):
                lines.append("- %s [%s %s] %s" % (
                    v["id"], v["severity"],
                    v["score"] if v["score"] is not None else "n/a", v["description"]))
            if s.get("vulns"):
                fixed = []
                for v in s["vulns"]:
                    for fv in v.get("fixed_in", []):
                        if fv not in fixed:
                            fixed.append(fv)
                lines.append("Running version: %s %s" % (s["product"] or s["name"], s["version"]))
                if fixed:
                    lines.append("Fixed in: " + ", ".join(fixed[:5]) + " (or newer)")
                lines.append("Fix: update %s to the latest supported version, "
                             "then re-scan." % (s["product"] or s["name"]))
                cmd = fix_command(s)
                if cmd:
                    lines.append("Command (Debian/Ubuntu/Kali): " + cmd)
                if s["port"] in (23, 21) or s["name"] in ("telnet", "ftp"):
                    lines.append("Note: this protocol sends data unencrypted. "
                                 "Prefer SSH or SFTP and disable this service.")
                if explain:
                    text = explain(s)
                    if text:
                        lines += ["", "AI explanation: " + text]
            lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------- commands
def cmd_scan(args):
    key = args.key or os.environ.get("SENTINEL_KEY") or getpass.getpass("Access key: ")
    owner, reason = check_access_key(key, args.keys or KEYS_PATH)
    if not owner:
        print("Access denied: %s." % reason, file=sys.stderr)
        return 1
    try:
        scope = load_scope(args.scope or SCOPE_PATH)
    except (OSError, ValueError) as e:
        print("Scope file problem: %s" % e, file=sys.stderr)
        return 1
    if not target_in_scope(args.target, scope):
        print("Refused: target is not inside the allowed scope file.", file=sys.stderr)
        log_scan(owner, args.target, "refused out of scope")
        return 1
    log_scan(owner, args.target, "started")
    try:
        xml_text = run_nmap(args.target, args.ports)
    except RuntimeError as e:
        print(str(e), file=sys.stderr)
        return 2
    hosts = parse_nmap_xml(xml_text)
    print("Found %d host(s). Checking vulnerabilities..." % len(hosts))
    audit(hosts, api_key=args.nvd_key)
    report = build_report(hosts, ai_explain if args.ai else None)
    with open(args.output, "w") as f:
        f.write(report)
    log_scan(owner, args.target, "finished")
    print("Report written to " + args.output)
    return 0


def cmd_issue_key(args):
    key, expires = issue_key(args.issue_key, args.keys, args.days, args.email)
    print("Key for %s: %s" % (args.issue_key, key))
    print("Expires: %s" % (expires or "never"))
    print("Send it only to the approved person. Only its hash is stored in %s." % (args.keys or KEYS_PATH))
    return 0


def cmd_revoke(args):
    if revoke_key(args.revoke, args.keys):
        print("Revoked key for %s." % args.revoke)
        return 0
    print("No such user: %s" % args.revoke, file=sys.stderr)
    return 1


def cmd_list_keys(args):
    rows = list_keys(args.keys)
    if not rows:
        print("No keys issued yet.")
        return 0
    print("%-16s %-8s %-11s %-11s %s" % ("NAME", "STATUS", "ISSUED", "EXPIRES", "EMAIL"))
    for r in rows:
        print("%-16s %-8s %-11s %-11s %s" % r)
    return 0



ADMIN_PATH = os.path.join(HOME_DIR, "admin.json")


def _hash_password(password, salt=None, rounds=200000):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), rounds).hex()
    return {"salt": salt, "hash": digest, "rounds": rounds}


def set_admin_password(password, path=None):
    path = path or ADMIN_PATH
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    with open(path, "w") as f:
        json.dump(_hash_password(password), f)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def admin_is_set(path=None):
    return os.path.exists(path or ADMIN_PATH)


def check_admin_password(password, path=None):
    try:
        with open(path or ADMIN_PATH) as f:
            rec = json.load(f)
        test = _hash_password(password, rec["salt"], rec["rounds"])["hash"]
        return hmac.compare_digest(test, rec["hash"])
    except (OSError, ValueError, KeyError):
        return False


def admin_login(path=None, max_tries=3):
    """Ask for the admin password. First run: create it."""
    if not admin_is_set(path):
        print("First run: create your admin password.")
        a = getpass.getpass("New admin password: ")
        if len(a) < 4:
            print("Too short (minimum 4 characters).", file=sys.stderr)
            return False
        if a.lower() in ("admin", "password", "1234", "12345678"):
            print("Warning: that is a weak password. Change it soon with --panel > change password.")
        b = getpass.getpass("Repeat password: ")
        if a != b:
            print("Passwords do not match.", file=sys.stderr)
            return False
        set_admin_password(a, path)
        print("Admin password saved.")
        return True
    for i in range(max_tries):
        if check_admin_password(getpass.getpass("Admin password: "), path):
            return True
        print("Wrong password.", file=sys.stderr)
        time.sleep(1)
    return False


def cmd_panel(args):
    if not admin_login():
        return 1
    menu = """
=== Sentinel control panel (Mr Umar) ===
 1) Issue a new key
 2) List keys
 3) Revoke a key
 4) Add allowed network (scope)
 5) Show allowed networks
 6) Show recent scan log
 7) Change admin password
 0) Exit
"""
    while True:
        print(menu)
        choice = input("Choose: ").strip()
        if choice == "0":
            return 0
        elif choice == "1":
            name = input("Name of applicant: ").strip()
            if not name:
                print("Name required.")
                continue
            days = input("Valid for how many days (0 = never) [30]: ").strip() or "30"
            email = input("Applicant email (optional): ").strip()
            if not days.isdigit():
                print("Days must be a number.")
                continue
            key, expires = issue_key(name, None, int(days), email)
            print("\nKey for %s: %s" % (name, key))
            print("Expires: %s" % (expires or "never"))
            print("Copy it now and send it only to the approved person.")
        elif choice == "2":
            cmd_list_keys(argparse.Namespace(keys=None))
        elif choice == "3":
            name = input("Name to revoke: ").strip()
            print("Revoked." if revoke_key(name) else "No such user.")
        elif choice == "4":
            net = input("Network (e.g. 192.168.1.0/24): ").strip()
            try:
                add_scope(net)
                print("Added.")
            except ValueError:
                print("Not a valid network.")
        elif choice == "5":
            cmd_show_scope(None)
        elif choice == "6":
            try:
                with open(LOG_FILE) as f:
                    print("".join(f.readlines()[-15:]) or "Log is empty.")
            except OSError:
                print("No scans logged yet.")
        elif choice == "7":
            new = getpass.getpass("New admin password: ")
            if len(new) < 4:
                print("Too short.")
            elif new != getpass.getpass("Repeat: "):
                print("Passwords do not match.")
            else:
                set_admin_password(new)
                print("Password changed.")
        else:
            print("Unknown choice.")


def cmd_install(args):
    dest = "/usr/local/bin/sentinel"
    src = os.path.abspath(__file__)
    try:
        shutil.copyfile(src, dest)
        os.chmod(dest, 0o755)
    except PermissionError:
        print("Need root. Run: sudo python3 %s --install" % os.path.basename(src), file=sys.stderr)
        return 1
    print("Installed. Now run `sentinel -h` from anywhere.")
    return 0


def cmd_add_scope(args):
    try:
        add_scope(args.add_scope)
    except ValueError:
        print("Not a valid network: %s" % args.add_scope, file=sys.stderr)
        return 1
    print("Added %s to scope (%s)." % (args.add_scope, SCOPE_PATH))
    return 0


def cmd_show_scope(args):
    try:
        nets = load_scope(SCOPE_PATH)
    except OSError:
        nets = []
    print("\n".join(str(n) for n in nets) if nets else "Scope is empty. Add one: sentinel --add-scope 192.168.1.0/24")
    return 0


def cmd_selftest(args):
    import tempfile, unittest
    from unittest import mock

    XML = """<?xml version="1.0"?><nmaprun>
<host><status state="up"/><address addr="192.168.1.10" addrtype="ipv4"/>
<hostnames><hostname name="server1"/></hostnames><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="7.2p2"><cpe>cpe:/a:openbsd:openssh:7.2p2</cpe></service></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.24.0"><cpe>cpe:/a:igor_sysoev:nginx:1.24.0</cpe></service></port>
<port protocol="tcp" portid="23"><state state="closed"/><service name="telnet"/></port></ports></host>
<host><status state="down"/><address addr="192.168.1.11" addrtype="ipv4"/></host>
<host><status state="up"/><address addr="192.168.1.12" addrtype="ipv4"/><ports/></host></nmaprun>"""
    NVD = {"vulnerabilities": [
        {"cve": {"id": "CVE-A", "descriptions": [{"lang": "en", "value": "low"}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 3.1, "baseSeverity": "LOW"}}]}}},
        {"cve": {"id": "CVE-B", "descriptions": [{"lang": "en", "value": "bad"}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}},
        {"cve": {"id": "CVE-C", "descriptions": [{"lang": "en", "value": "v2"}],
                 "metrics": {"cvssMetricV2": [{"baseSeverity": "HIGH", "cvssData": {"baseScore": 7.5}}]}}},
        {"cve": {"id": "CVE-D", "descriptions": [{"lang": "en", "value": "none"}], "metrics": {}}}]}

    class T(unittest.TestCase):
        def test_parse_nmap(self):
            hosts = parse_nmap_xml(XML)
            self.assertEqual(len(hosts), 2)
            self.assertEqual([s["port"] for s in hosts[0]["services"]], [22, 80])

        def test_nvd_sort(self):
            self.assertEqual([x["id"] for x in parse_nvd(NVD)],
                             ["CVE-B", "CVE-C", "CVE-A", "CVE-D"])

        def test_fixed_versions_and_command(self):
            data = {"vulnerabilities": [{"cve": {"id": "CVE-X",
                "descriptions": [{"lang": "en", "value": "x"}],
                "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.1, "baseSeverity": "HIGH"}}]},
                "configurations": [{"nodes": [{"cpeMatch": [
                    {"versionEndExcluding": "9.6"}, {"versionEndExcluding": "9.6"}]}]}]}}]}
            v = parse_nvd(data)
            self.assertEqual(v[0]["fixed_in"], ["9.6"])
            svc = {"product": "OpenSSH", "name": "ssh", "cpe": "cpe:/a:openbsd:openssh:7.2",
                   "version": "7.2", "port": 22, "proto": "tcp", "vulns": v}
            host = {"ip": "1.1.1.1", "hostname": "", "services": [svc]}
            rep = build_report([host])
            self.assertIn("Fixed in: 9.6", rep)
            self.assertIn("Running version: OpenSSH 7.2", rep)
            self.assertIn("--only-upgrade openssh-server", rep)

        def test_scope_add(self):
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "sub", "s.txt")
                add_scope("10.1.0.0/24", p)
                self.assertTrue(target_in_scope("10.1.0.7", load_scope(p)))
                with self.assertRaises(ValueError):
                    add_scope("nonsense", p)

        def test_admin_password(self):
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "a.json")
                self.assertFalse(admin_is_set(p))
                self.assertFalse(check_admin_password("x", p))
                set_admin_password("s3cret!", p)
                self.assertTrue(admin_is_set(p))
                self.assertTrue(check_admin_password("s3cret!", p))
                self.assertFalse(check_admin_password("wrong", p))
                self.assertFalse(check_admin_password("", p))
                raw = open(p).read()
                self.assertNotIn("s3cret!", raw)
                set_admin_password("new-pass", p)
                self.assertFalse(check_admin_password("s3cret!", p))
                self.assertTrue(check_admin_password("new-pass", p))

        def test_cpe(self):
            self.assertEqual(len(cpe_to_search("cpe:/a:openbsd:openssh:7.2p2").split(":")), 13)

        def test_keys(self):
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "k.json")
                key, exp = issue_key("umar", p, days=30)
                self.assertEqual(check_access_key(key, p)[0], "umar")
                self.assertIsNone(check_access_key("wrong", p)[0])
                self.assertIsNone(check_access_key("", p)[0])
                self.assertEqual(check_access_key(key, p, now="2999-01-01")[1].split(" on")[0],
                                 "key expired")
                k2, e2 = issue_key("forever", p, days=0)
                self.assertIsNone(e2)
                self.assertEqual(check_access_key(k2, p, now="2999-01-01")[0], "forever")
                self.assertTrue(revoke_key("umar", p))
                self.assertEqual(check_access_key(key, p)[1], "key revoked")
                self.assertFalse(revoke_key("nobody", p))
                self.assertEqual(check_access_key(k2, p)[0], "forever")
                self.assertEqual(len(list_keys(p)), 2)

        def test_old_key_format(self):
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "k.json")
                with open(p, "w") as f:
                    json.dump({"old": hash_key("abc")}, f)
                self.assertEqual(check_access_key("abc", p)[0], "old")
                self.assertTrue(revoke_key("old", p))
                self.assertEqual(check_access_key("abc", p)[1], "key revoked")

        def test_scope(self):
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "s.txt")
                with open(p, "w") as f:
                    f.write("# lan\n192.168.1.0/24\n")
                sc = load_scope(p)
            self.assertTrue(target_in_scope("192.168.1.5", sc))
            self.assertTrue(target_in_scope("192.168.1.0/28", sc))
            self.assertFalse(target_in_scope("192.168.0.0/16", sc))
            self.assertFalse(target_in_scope("10.0.0.1", sc))
            self.assertFalse(target_in_scope("bad", sc))

        def test_report(self):
            hosts = parse_nmap_xml(XML)
            audit(hosts, lookup=lambda c, k: parse_nvd(NVD) if "openssh" in c else [], delay=0)
            rep = build_report(hosts, explain=lambda s: "upgrade now")
            self.assertIn("CVE-B", rep)
            self.assertIn("Findings: Critical 1", rep)
            self.assertIn("AI explanation: upgrade now", rep)
            self.assertLess(rep.index("22/tcp"), rep.index("80/tcp"))

        def test_lookup_error(self):
            hosts = parse_nmap_xml(XML)
            def boom(c, k): raise RuntimeError("down")
            audit(hosts, lookup=boom, delay=0)
            rep = build_report(hosts)
            self.assertIn("Lookup error", rep)
            self.assertNotIn("No known CVEs", rep)

        def test_ai_mock(self):
            svc = {"product": "x", "version": "1", "port": 22, "vulns": [{"id": "CVE-B"}]}
            resp = mock.Mock()
            resp.json.return_value = {"content": [{"text": " ok "}]}
            resp.raise_for_status = lambda: None
            self.assertEqual(ai_explain(svc, "k", "m", post=mock.Mock(return_value=resp)), "ok")
            self.assertEqual(ai_explain(svc, "", "m"), "")

        def test_cli(self):
            with tempfile.TemporaryDirectory() as d:
                kp, sp, op = [os.path.join(d, n) for n in ("k.json", "s.txt", "r.md")]
                key, _ = issue_key("umar", kp)
                with open(sp, "w") as f:
                    f.write("192.168.1.0/24\n")
                def run(target, k):
                    ns = argparse.Namespace(target=target, ports=None, keys=kp, scope=sp,
                                            output=op, ai=False, nvd_key=None, key=None)
                    with mock.patch.dict(os.environ, {"SENTINEL_KEY": k}):
                        return cmd_scan(ns)
                global LOG_FILE
                LOG_FILE = os.path.join(d, "log.txt")
                self.assertEqual(run("192.168.1.0/24", "bad"), 1)
                self.assertEqual(run("10.0.0.0/8", key), 1)
                with mock.patch(__name__ + ".run_nmap", return_value=XML), \
                     mock.patch(__name__ + ".nvd_lookup",
                                side_effect=lambda c, k: parse_nvd(NVD) if "openssh" in c else []), \
                     mock.patch("time.sleep"):
                    self.assertEqual(run("192.168.1.0/24", key), 0)
                with open(op) as f:
                    self.assertIn("CVE-B", f.read())

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(T)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1



OWNER_ONLY = ("issue_key", "revoke", "list_keys", "add_scope", "show_scope")


def require_admin(args):
    return admin_login()


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="sentinel",
        description="Sentinel by Mr Umar (Founder) - defensive network vulnerability scanner. "
                    "Scan only networks you own or are authorised to test.")
    ap.add_argument("target", nargs="?", help="IP or CIDR to scan, e.g. 192.168.1.0/24")
    ap.add_argument("-k", "--key", help="your access key (or set SENTINEL_KEY)")
    ap.add_argument("-p", "--ports", help="ports: 22,80,443 | 1-1024 | - for all (default: top ports)")
    ap.add_argument("-o", "--output", default="report.md", help="report file (default report.md)")
    ap.add_argument("--ai", action="store_true", help="add AI explanations to the report")
    ap.add_argument("--nvd-key", default=os.environ.get("NVD_API_KEY"), help="NVD API key (faster lookups)")
    ap.add_argument("--keys", default=None, help="keys file (default ~/.sentinel/keys.json)")
    ap.add_argument("--scope", default=None, help="scope file (default ~/.sentinel/scope.txt)")
    own = ap.add_argument_group("owner commands")
    own.add_argument("--issue-key", metavar="NAME", help="create an access key for an approved user")
    own.add_argument("--days", type=int, default=30, help="key validity in days, 0 = never (default 30)")
    own.add_argument("--email", default="", help="applicant email, saved with the key")
    own.add_argument("--revoke", metavar="NAME", help="cancel a user's key")
    own.add_argument("--list-keys", action="store_true", help="show all keys and status")
    own.add_argument("--add-scope", metavar="CIDR", help="allow scanning this network")
    own.add_argument("--show-scope", action="store_true", help="show allowed networks")
    own.add_argument("--install", action="store_true", help="install as the `sentinel` command")
    own.add_argument("--selftest", action="store_true", help="run built-in tests")
    own.add_argument("--panel", action="store_true", help="open the admin control panel (password)")

    args = ap.parse_args(argv)
    if args.ports == "-":
        args.ports = "1-65535"
    if args.install:
        return cmd_install(args)
    if args.selftest:
        return cmd_selftest(args)
    if args.panel:
        return cmd_panel(args)
    if any(getattr(args, n) for n in OWNER_ONLY):
        if not require_admin(args):
            return 1
    if args.issue_key:
        return cmd_issue_key(args)
    if args.revoke:
        return cmd_revoke(args)
    if args.list_keys:
        return cmd_list_keys(args)
    if args.add_scope:
        return cmd_add_scope(args)
    if args.show_scope:
        return cmd_show_scope(args)
    if not args.target:
        ap.print_help()
        return 1
    return cmd_scan(args)


if __name__ == "__main__":
    sys.exit(main())
