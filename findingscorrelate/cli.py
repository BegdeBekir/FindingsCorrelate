"""FindingsCorrelate — joins the JSON output of the toolkit's scanners and finds what only shows up together.

Each scanner sees one protocol. An attack path usually needs two or three of their findings at once: LLMNR answered
on the wire *and* SMB signing off on the servers is an NTLM relay; a coercible domain controller *and* an AD CS web
enrolment endpoint is ESC8; Kerberoastable accounts *and* a 7-character password policy is a crackable service
account. FindingsCorrelate reads any number of reports (files, directories, a PentestRunner output folder), removes
duplicates, scores every host and reports the attack chains whose ingredients are all present — with the original
findings as evidence. It reads files only: no network traffic."""
from __future__ import annotations

import fnmatch
import json
import os
from dataclasses import dataclass, field

from . import __version__
from . import _core as core

COLUMNS = [("host", "HOST"), ("score", "SCORE"), ("critical", "CRIT"), ("high", "HIGH"), ("medium", "MED"), ("low", "LOW"),
           ("chains", "CHAINS"), ("tools", "TOOLS"), ("top", "TOP FINDING")]
WEIGHT = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}
RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

POISON = ["nameres-llmnr*", "nameres-netbios*", "nameres-mdns*", "nameres-wpad-query", "nameres-no-llmnr-gpo", "nameres-no-netbios-gpo",
          "wpad-*", "dhcp-wpad", "dhcp-netbios-broadcast", "ipv6-mitm6-exposure", "ipv6-not-restricted-by-gpo", "hostsweep-nbns", "nbns*"]
COERCE = ["coerce-*", "rpc-coercion-over-tcp"]
SMB_UNSIGNED = ["smb-signing-not-required", "relay-smb-signing", "sccm-smb-signing", "host-smb-signing"]
LDAP_RELAY = ["ldap-signing-not-required", "ldaps-channel-binding-not-required", "relay-ldap-signing", "relay-ldaps-channel-binding"]
SECRETS = ["share-secret-*", "gpp-cpassword", "sysvol-script-*", "ad-password-in-description", "userenum-description-password",
           "ad-readable-password-attribute", "snmp-process-secrets", "host-autologon-password", "cleartext-credential", "voip-provisioning-*",
           "cfg-cleartext-password", "cfg-type7-password", "laps-password-readable"]
LATERAL = ["host-broad-local-admin", "laps-not-deployed", "laps-coverage-gap", "laps-broad-readers", "laps-broad-decryptor"]
LINUX_PRIVESC = ["linux-sudo-*", "linux-suid-gtfobins", "linux-capabilities", "linux-root-group", "linux-docker-socket", "linux-shadow-readable",
                 "linux-sensitive-writable", "linux-cron-writable"]
TAKEOVER = ["takeover-cname", "takeover-cname-unregistered", "takeover-ns", "takeover-ns-unregistered"]
WEB_TRUST = ["web-cookie-flags", "web-cors-reflect", "web-cors-null", "content-js-secret", "web-host-header"]
LEAKED_KEYS = ["code-leak", "content-js-secret", "content-env", "content-key", "content-config", "content-git", "urls-secret",
               "content-actuator", "content-dump"]
CLOUD_STORAGE = ["bucket-public-list", "bucket-public-write", "bucket-inventory"]
FORGED_TOKEN = ["api-jwt-none", "api-jwt-signature"]
API_REACH = ["api-bfla", "api-data-exposure", "api-bola", "api-delete-unauthorised"]
EXPOSED_INTERNAL = ["subdomain-sensitive-exposed", "subdomain-internal-ip", "content-internal-hosts"]
DEBUG_SURFACE = ["content-actuator", "content-debug", "content-phpinfo", "content-server-status", "web-verbose-errors", "content-admin",
                 "content-git", "content-env"]
LINUX_ENTRY = ["ssh-password-auth", "linux-ssh-password-auth", "default-login-ssh*", "linux-empty-password", "linux-ssh-empty-passwords"]


@dataclass
class Rule:
    check: str
    title: str
    severity: str
    needs: list            # list of pattern groups; every group must match at least one finding
    scope: str             # "network": anywhere in the data; "host": all groups on the same host
    detail: str
    fix: str
    ttp: str = ""
    targets: int = 1       # index of the group whose hosts are the "victims" listed in the title


RULES = [
    Rule("chain-ntlm-relay-smb", "NTLM relay to SMB: name poisoning or coercion + SMB signing not required", "critical",
         [POISON + COERCE, SMB_UNSIGNED], "network",
         "Hosts answer or send LLMNR / NBT-NS / WPAD / DHCPv6 queries, or can be coerced to authenticate; and SMB servers do "
         "not require signing. Together this is the classic relay: the captured authentication is forwarded to an unsigned "
         "server and runs as the victim there (administrators' sessions give code execution).",
         "Require SMB signing everywhere (GPO 'Digitally sign communications (always)'); disable LLMNR, NBT-NS and WPAD "
         "auto-detection; block DHCPv6 / router advertisements from clients.", "T1557.001"),
    Rule("chain-ntlm-relay-ldap", "NTLM relay to LDAP: coercion / mitm6 + LDAP signing or channel binding not enforced", "critical",
         [COERCE + ["ipv6-mitm6-exposure", "coerce-webclient"], LDAP_RELAY], "network",
         "A machine account can be made to authenticate (coercion, WebClient, IPv6 DNS takeover) and domain controllers "
         "accept that authentication relayed to LDAP. Relayed to LDAP it can configure resource-based constrained "
         "delegation or shadow credentials on the victim computer — a path to its local SYSTEM, or to domain admin when the "
         "victim is a domain controller.",
         "Enforce LDAP signing and LDAPS channel binding on every DC; disable the coercible RPC interfaces / WebClient.", "T1557"),
    Rule("chain-adcs-esc8", "AD CS ESC8: coercible host + NTLM web enrolment", "critical",
         [COERCE + ["ipv6-mitm6-exposure"] + POISON, ["adcs-esc8*", "relay-http-ntlm", "relay-https-no-epa"]], "network",
         "Authentication that can be forced or captured can be relayed to the certificate authority's web enrolment, "
         "which issues a certificate for the victim — for a coerced domain controller that is a certificate for the DC "
         "and therefore the domain.",
         "Disable NTLM on the CA web endpoints (or remove them); require HTTPS with Extended Protection for Authentication.", "T1649"),
    Rule("chain-unconstrained-coercion", "Unconstrained delegation + coercible domain controller", "critical",
         [["deleg-unconstrained-*"], COERCE], "network",
         "A host with unconstrained delegation receives the TGT of every account that authenticates to it. Coercing a "
         "domain controller to authenticate to that host hands over the DC's TGT — DCSync follows.",
         "Remove unconstrained delegation (use constrained / resource-based); add privileged accounts to Protected Users; "
         "disable the Print Spooler and the other coercible interfaces on DCs.", "T1558", targets=0),
    Rule("chain-rbcd-maq", "Machine account quota + LDAP relay: resource-based delegation", "high",
         [["maq-users-can-add-computers", "maq-create-child"], LDAP_RELAY], "network",
         "Any user can create computer accounts, and LDAP does not enforce signing: a relayed or coerced authentication "
         "configures resource-based constrained delegation from an attacker-created computer to the victim.",
         "Set ms-DS-MachineAccountQuota to 0 and enforce LDAP signing / channel binding.", "T1134", targets=0),
    Rule("chain-roastable-weak-policy", "Roastable accounts + weak password policy", "high",
         [["krb-kerberoastable", "krb-asrep-roastable", "userenum-asrep"], ["ad-weak-password-policy"]], "network",
         "Kerberoastable / AS-REP roastable accounts can be requested by any user and cracked offline; with a weak "
         "domain password policy their passwords are likely in reach of a wordlist.",
         "Use gMSAs or 25+ character random passwords for service accounts; require pre-authentication; raise the policy.", "T1558.003", targets=0),
    Rule("chain-credential-reuse", "Exposed credentials + shared local administrator", "high",
         [SECRETS, LATERAL], "network",
         "Passwords were found in readable places (shares, SYSVOL, descriptions, SNMP, auto-logon, cleartext protocols) and "
         "local administrator rights are broad or LAPS is missing: one recovered password is likely to work on many hosts.",
         "Remove and rotate the exposed secrets; deploy Windows LAPS everywhere; remove broad groups from local Administrators.", "T1552", targets=0),
    Rule("chain-tier0-connect", "Entra Connect with DCSync + weak local administration", "high",
         [["hybrid-connect-dcsync"], LATERAL], "network",
         "The Entra Connect sync account can replicate every password hash, and its server is administered like an "
         "ordinary member server (broad local admins / no LAPS). Owning that server owns the domain and the tenant.",
         "Administer the Connect server as Tier 0 only, with its own admin accounts and LAPS.", "T1003.006", targets=0),
    Rule("chain-linux-root", "Linux host: remote entry + local privilege escalation", "high",
         [LINUX_ENTRY, LINUX_PRIVESC], "host",
         "The same host accepts password SSH logins (or has a default / empty password) and has a local path to root.",
         "Fix the local privilege-escalation findings; use key-only SSH.", "T1548", targets=0),
    Rule("chain-guest-to-internal", "Guest network reaches hosts with serious findings", "high",
         [["guest-reaches-internal", "guest-gateway-management"], ["*"]], "network",
         "From the guest network internal addresses are reachable, and the internal scans report high or critical "
         "findings: a visitor's device is one step from them.",
         "Isolate the guest network (only internet egress, client isolation).", "T1133"),
    Rule("chain-takeover-session", "Subdomain takeover + parent-domain trust (cookies, CORS)", "critical",
         [TAKEOVER, WEB_TRUST], "network",
         "A subdomain points to a resource anyone can claim, and the organisation's sites trust their own subdomains: "
         "cookies without SameSite / Secure scoped to the parent domain, CORS that reflects origins, Host-header "
         "reflection. Content served from the claimed subdomain reads or plants session cookies and calls the APIs "
         "with the victims' sessions — phishing on the real domain comes for free.",
         "Remove the dangling DNS records now; scope cookies to exact hosts (no Domain attribute) with SameSite and "
         "Secure; allow-list CORS origins instead of trusting every subdomain.", "T1584.001"),
    Rule("chain-leaked-keys-cloud", "Leaked credentials + the organisation's cloud storage", "high",
         [LEAKED_KEYS, CLOUD_STORAGE], "network",
         "Keys, passwords or configuration files are exposed in public code, client-side JavaScript, archived URLs or "
         "files on the web servers, and the organisation's storage buckets were found. Cloud keys found this way are "
         "routinely valid for those buckets (and more).",
         "Revoke and rotate every exposed key; check the cloud audit logs for their use; make the buckets private.", "T1552.001", targets=1),
    Rule("chain-api-forged-token", "Forged API tokens reach privileged functions or other users' data", "critical",
         [FORGED_TOKEN, API_REACH], "host",
         "The API accepts tokens with alg=none or without a valid signature, and the same API exposes admin functions, "
         "other users' objects or sensitive fields: anyone can mint a token for any user or role and read or change "
         "their data.",
         "Verify every JWT signature with a fixed algorithm; then fix object- and function-level authorisation.", "T1550.001"),
    Rule("chain-api-sqli-data", "SQL error from an API that also returns sensitive fields", "high",
         [["api-sql-error"], ["api-data-exposure", "api-no-auth", "api-bola"]], "host",
         "An API passes ids unescaped into SQL and the same API already returns sensitive or unauthorised data: the "
         "injection is likely to read the whole database (password hashes included).",
         "Use parameterised queries throughout; return only the fields the client needs.", "T1190"),
    Rule("chain-exposed-internal-debug", "Internal / development systems on the internet with debug or source exposure", "high",
         [EXPOSED_INTERNAL, DEBUG_SURFACE], "network",
         "Development, admin or internal names resolve publicly and the web checks found debug endpoints, verbose "
         "errors, exposed repositories or environment files: the systems meant to stay behind the VPN are reachable "
         "and leak their internals.",
         "Move non-production and admin systems behind the VPN / an allow-list; disable debug features and remove "
         "repositories and .env files from web roots.", "T1190"),
    Rule("chain-wifi-credential-capture", "Enterprise Wi-Fi credentials exposed to a rogue access point", "high",
         [["eap-self-signed", "eap-default-certificate", "eap-public-ca", "wlan-eap-no-server-validation", "wlan-eap-no-server-name"],
          ["eap-weak-method", "eap-methods", "eap-identity-cleartext", "wlan-eap-*"]], "network",
         "Clients authenticate with password-based EAP (PEAP / TTLS) and the RADIUS certificate is self-signed / default / "
         "from a public CA, or client profiles do not validate it: users trust whatever certificate an access point with "
         "the same SSID presents, and the inner authentication goes to that access point.",
         "Deploy a CA-issued RADIUS certificate and push profiles that pin the CA and the server name; prefer EAP-TLS.", "T1557"),
]


def load(paths) -> tuple[list, list]:
    """-> (findings as dicts with 'tool', files read)."""
    files = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, names in os.walk(p):
                files += [os.path.join(root, n) for n in sorted(names) if n.endswith((".json", ".jsonl"))]
        elif os.path.isfile(p):
            files.append(p)
        else:
            raise core.TargetError("no such file or directory: %s" % p)
    out, used = [], []
    for f in files:
        try:
            with open(f, encoding="utf-8") as fh:
                text = fh.read()
        except OSError:
            continue
        docs = []
        if f.endswith(".jsonl"):
            for ln in text.splitlines():
                try:
                    docs.append(json.loads(ln))
                except ValueError:
                    pass
        else:
            try:
                docs = [json.loads(text)]
            except ValueError:
                continue
        got = False
        for d in docs:
            if isinstance(d, dict) and isinstance(d.get("findings"), list):
                tool = d.get("tool", os.path.basename(f))
                for x in d["findings"]:
                    if isinstance(x, dict) and x.get("check"):
                        out.append(dict(x, tool=x.get("tool", tool)))
                        got = True
            elif isinstance(d, dict) and d.get("check") and d.get("severity"):
                out.append(dict(d, tool=d.get("tool", os.path.basename(f).rsplit(".", 1)[0])))
                got = True
        if got:
            used.append(f)
    return out, used


def dedupe(findings: list) -> list:
    seen = {}
    for f in findings:
        key = (str(f.get("host", "")), f.get("port"), f["check"], f.get("title", ""))
        if key not in seen or RANK.get(f.get("severity"), 0) > RANK.get(seen[key].get("severity"), 0):
            seen[key] = f
    return list(seen.values())


def matches(f: dict, patterns) -> bool:
    return any(fnmatch.fnmatchcase(f["check"], p) for p in patterns)


def correlate(findings: list) -> list:
    out = []
    for r in RULES:
        groups = []
        for g in r.needs:
            hit = [f for f in findings if matches(f, g)]
            if g == ["*"]:
                hit = [f for f in findings if RANK.get(f.get("severity"), 0) >= 3 and not f["check"].startswith(("guest-", "chain-"))]
            groups.append(hit)
        if r.scope == "host":
            hosts = set.intersection(*[{f.get("host") for f in g} for g in groups]) if all(groups) else set()
            for h in sorted(hosts, key=str):
                ev = [f for g in groups for f in g if f.get("host") == h]
                out.append(make(r, h, ev, [h]))
        elif all(groups):
            victims = sorted({str(f.get("host")) for f in groups[r.targets]})
            out.append(make(r, "network", [f for g in groups for f in g], victims))
    return out


def make(r: Rule, host, ev: list, victims: list) -> core.Finding:
    ev = sorted(ev, key=lambda f: (-RANK.get(f.get("severity"), 0), str(f.get("host")), f["check"]))
    title = r.title + ((" — %s" % ", ".join(victims[:4]) + (" +%d" % (len(victims) - 4) if len(victims) > 4 else "")) if r.scope != "host" else "")
    return core.Finding(str(host), None, r.check, title, r.severity, r.detail,
                        {"attack": r.ttp, "hosts": victims[:50],
                         "based_on": ["%s %s %s" % (f.get("tool", "?"), core.hostport(f.get("host", ""), f.get("port")), f["check"]) for f in ev[:25]]},
                        r.fix)


def host_rows(findings: list, chains: list) -> list:
    hosts = {}
    for f in findings:
        h = hosts.setdefault(str(f.get("host", "")), {"host": str(f.get("host", "")), "score": 0, "critical": 0, "high": 0, "medium": 0,
                                                     "low": 0, "chains": 0, "tools": set(), "top": None})
        sev = f.get("severity", "info")
        h["score"] += WEIGHT.get(sev, 0)
        if sev in h:
            h[sev] += 1
        h["tools"].add(f.get("tool", "?"))
        if h["top"] is None or RANK.get(sev, 0) > RANK.get(h["top"].get("severity"), 0):
            h["top"] = f
    for c in chains:
        for v in c.evidence["hosts"]:
            if v in hosts:
                hosts[v]["chains"] += 1
                hosts[v]["score"] += WEIGHT[c.severity]
    rows = []
    for h in hosts.values():
        h["tools"] = len(h["tools"])
        h["top"] = h["top"]["title"][:70] if h["top"] else ""
        rows.append(h)
    return sorted(rows, key=lambda r: (-r["score"], r["host"]))


async def run(args) -> int:
    paths = list(args.targets or []) + list(args.from_results or []) + list(args.input or [])
    if not paths:
        raise core.TargetError("give report files or directories (e.g. a PentestRunner output folder)")
    raw, used = load(paths)
    if not used:
        raise core.TargetError("no toolkit reports (JSON with 'findings') found in %s" % ", ".join(paths))
    findings = [f for f in dedupe(raw) if not f["check"].startswith("chain-")]
    chains = correlate(findings)
    report = core.Report("findingscorrelate", __version__, targets=len(used))
    report.results = host_rows(findings, chains)
    report.findings = chains
    if args.include_findings:
        report.findings += [core.Finding(str(f.get("host", "")), f.get("port"), f["check"], f.get("title", ""), f.get("severity", "info")
                                         if f.get("severity") in RANK else "info", f.get("detail", ""),
                                         dict(f.get("evidence") or {}, tool=f.get("tool")), f.get("remediation", "")) for f in findings]
    core.info("findingscorrelate: %d report(s), %d unique finding(s) on %d host(s), %d chain(s)" % (
        len(used), len(findings), len(report.results), len(chains)), args.quiet)
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("findingscorrelate", "Joins the JSON reports of the toolkit's scanners: removes duplicates, scores hosts and "
                         "reports attack chains that need several findings together (NTLM relay, ESC8, unconstrained delegation + "
                         "coercion, credential reuse ...). TARGET is a report file or a directory of reports.", __version__,
                         epilog="examples:\n  findingscorrelate out/                      # a PentestRunner output folder\n"
                                "  findingscorrelate smb.json ldap.json nameres.json -o chains.md\n"
                                "  findingscorrelate out/ --include-findings -o all.csv")
    g = p.add_argument_group("correlation")
    g.add_argument("-i", "--input", action="append", metavar="PATH", help="report file or directory (same as a TARGET); repeatable")
    g.add_argument("--include-findings", action="store_true", help="also output the deduplicated original findings")
    p.set_defaults(no_targets_ok=True)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
