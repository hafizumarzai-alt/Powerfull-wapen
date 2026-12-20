#!/usr/bin/env python3
# netaudit - Founder: Mr Umar
"""netaudit: defensive network scanner with vulnerability report (single file).

Only scan networks you own or have written permission to test.

Setup (Ubuntu):
    sudo apt install nmap
    pip install requests

Usage:
    python3 netaudit.py issue-key umar          # create access key (shown once)
    echo "192.168.1.0/24" > scope.txt           # allowed networks
    NETAUDIT_KEY=<key> python3 netaudit.py scan 192.168.1.0/24 -p 22,80,443
    python3 netaudit.py selftest                # run built-in tests

Optional env vars: NVD_API_KEY, ANTHROPIC_API_KEY, NETAUDIT_AI_MODEL, NETAUDIT_LOG
"""
import argparse, getpass, hashlib, hmac, ipaddress, json, os, secrets
import shutil, subprocess, sys, time
import xml.etree.ElementTree as ET

try:
    import requests
except ImportError:
    requests = None

LOG_FILE = os.environ.get("NETAUDIT_LOG", "netaudit_scans.log")
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}


# ---------------------------------------------------------------- access
def hash_key(key):
    return hashlib.sha256(key.encode()).hexdigest()


def check_access_key(key, keys_file):
    """keys_file is JSON {"owner": "<sha256 of key>"}. Returns owner or None."""
    if not key:
        return None
    try:
        with open(keys_file) as f:
            allowed = json.load(f)
    except (OSError, ValueError):
        return None
    given = hash_key(key)
    found = None
    for owner, digest in allowed.items():
        if hmac.compare_digest(given, digest):
            found = owner
    return found


def issue_key(name, path="keys.json"):
    data = {}
    if os.path.exists(path):
        with open(path) as f:
            data = json.load(f)
    key = secrets.token_urlsafe(24)
    data[name] = hash_key(key)
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
    return key


def load_scope(scope_file):
    nets = []
    with open(scope_file) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                nets.append(ipaddress.ip_network(line, strict=False))
    return nets


def target_in_scope(target, scope):
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return False
    return any(net.version == s.version and net.subnet_of(s) for s in scope)


def log_scan(owner, target, note=""):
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
                    "description": desc[:300]})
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
    model = model or os.environ.get("NETAUDIT_AI_MODEL", "")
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


def build_report(hosts, explain=None):
    lines = ["# Network audit report", "", "netaudit by Mr Umar (Founder)", "",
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
                lines.append("Fix: update %s to the latest supported version, "
                             "then re-scan." % (s["product"] or s["name"]))
                if explain:
                    text = explain(s)
                    if text:
                        lines += ["", "AI explanation: " + text]
            lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------- commands
def cmd_scan(args):
    key = os.environ.get("NETAUDIT_KEY") or getpass.getpass("Access key: ")
    owner = check_access_key(key, args.keys)
    if not owner:
        print("Access denied: invalid access key.", file=sys.stderr)
        return 1
    try:
        scope = load_scope(args.scope)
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
    key = issue_key(args.name, args.keys)
    print("Key for %s: %s" % (args.name, key))
    print("Save it now. Only its hash is stored in %s." % args.keys)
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

        def test_cpe(self):
            self.assertEqual(len(cpe_to_search("cpe:/a:openbsd:openssh:7.2p2").split(":")), 13)

        def test_keys(self):
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "k.json")
                key = issue_key("umar", p)
                self.assertEqual(check_access_key(key, p), "umar")
                self.assertIsNone(check_access_key("wrong", p))
                self.assertIsNone(check_access_key("", p))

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
                key = issue_key("umar", kp)
                with open(sp, "w") as f:
                    f.write("192.168.1.0/24\n")
                def run(target, k):
                    ns = argparse.Namespace(target=target, ports=None, keys=kp, scope=sp,
                                            output=op, ai=False, nvd_key=None)
                    with mock.patch.dict(os.environ, {"NETAUDIT_KEY": k}):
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


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="netaudit by Mr Umar (Founder) - defensive network vulnerability audit")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="scan a network and write a report")
    sc.add_argument("target", help="IP or CIDR, e.g. 192.168.1.0/24")
    sc.add_argument("-p", "--ports", help="e.g. 22,80,443 or 1-1024 (default: nmap top ports)")
    sc.add_argument("--keys", default="keys.json")
    sc.add_argument("--scope", default="scope.txt")
    sc.add_argument("-o", "--output", default="report.md")
    sc.add_argument("--ai", action="store_true", help="add AI explanations")
    sc.add_argument("--nvd-key", default=os.environ.get("NVD_API_KEY"))
    sc.set_defaults(func=cmd_scan)

    ik = sub.add_parser("issue-key", help="create an access key for an approved user")
    ik.add_argument("name")
    ik.add_argument("--keys", default="keys.json")
    ik.set_defaults(func=cmd_issue_key)

    st = sub.add_parser("selftest", help="run built-in tests")
    st.set_defaults(func=cmd_selftest)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
