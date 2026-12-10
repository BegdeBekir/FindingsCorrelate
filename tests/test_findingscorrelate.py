import json

import pytest

from findingscorrelate import cli


def f(host, check, sev="high", port=None, title=None):
    return {"host": host, "port": port, "check": check, "title": title or check, "severity": sev, "detail": "", "evidence": {}, "remediation": ""}


def report(tool, *findings):
    return {"tool": tool, "version": "1.0.0", "findings": list(findings), "results": []}


def write(tmp_path, name, doc):
    p = tmp_path / name
    p.write_text(json.dumps(doc))
    return p


def chains(*findings):
    return {c.check: c for c in cli.correlate(list(findings))}


def test_relay_smb_needs_both_halves():
    assert "chain-ntlm-relay-smb" not in chains(f("10.0.0.5", "smb-signing-not-required"))
    assert "chain-ntlm-relay-smb" not in chains(f("10.0.0.0/24", "nameres-llmnr-queries"))
    c = chains(f("10.0.0.0/24", "nameres-llmnr-queries"), f("10.0.0.5", "smb-signing-not-required"), f("10.0.0.6", "relay-smb-signing"))
    r = c["chain-ntlm-relay-smb"]
    assert r.severity == "critical" and r.evidence["hosts"] == ["10.0.0.5", "10.0.0.6"]
    assert "10.0.0.5" in r.title and r.evidence["attack"] == "T1557.001"
    assert any("nameres-llmnr-queries" in b for b in r.evidence["based_on"])


def test_relay_ldap_and_esc8():
    c = chains(f("dc01", "coerce-efsr"), f("dc01", "ldap-signing-not-required", "medium"), f("ca01", "adcs-esc8"))
    assert c["chain-ntlm-relay-ldap"].evidence["hosts"] == ["dc01"]
    assert c["chain-adcs-esc8"].evidence["hosts"] == ["ca01"]


def test_unconstrained_and_rbcd():
    c = chains(f("corp.local", "deleg-unconstrained-computers"), f("dc01", "coerce-rprn"),
               f("corp.local", "maq-users-can-add-computers", "medium"), f("dc01", "relay-ldap-signing"))
    assert c["chain-unconstrained-coercion"].evidence["hosts"] == ["corp.local"]
    assert c["chain-rbcd-maq"].severity == "high"


def test_roast_credential_reuse_tier0():
    c = chains(f("corp.local", "krb-kerberoastable"), f("corp.local", "ad-weak-password-policy", "medium"),
               f("fs01", "share-secret-gpp-cpassword", "critical"), f("corp.local", "laps-not-deployed"),
               f("corp.local", "hybrid-connect-dcsync"))
    assert {"chain-roastable-weak-policy", "chain-credential-reuse", "chain-tier0-connect"} <= set(c)
    assert c["chain-credential-reuse"].evidence["hosts"] == ["fs01"]


def test_linux_chain_is_per_host():
    c = cli.correlate([f("10.0.0.7", "ssh-password-auth", "low"), f("10.0.0.8", "linux-suid-gtfobins")])
    assert c == []
    c = cli.correlate([f("10.0.0.7", "linux-ssh-password-auth", "low"), f("10.0.0.7", "linux-sudo-nopasswd-all"),
                       f("10.0.0.9", "ssh-password-auth", "low"), f("10.0.0.9", "linux-docker-socket", "critical")])
    assert sorted(x.host for x in c) == ["10.0.0.7", "10.0.0.9"]


def test_guest_chain_needs_serious_internal_findings():
    assert cli.correlate([f("guest", "guest-reaches-internal"), f("10.0.0.5", "smb-null-session", "medium")]) == []
    c = chains(f("guest", "guest-reaches-internal"), f("10.0.0.5", "smbvuln-ms17-010", "critical"))
    assert c["chain-guest-to-internal"].evidence["hosts"] == ["10.0.0.5"]


def test_wifi_chain():
    assert chains(f("radius", "eap-self-signed")) == {}
    c = chains(f("radius", "eap-self-signed"), f("Corp-WiFi", "eap-methods", "info"))
    assert c["chain-wifi-credential-capture"].severity == "high"


def test_dedupe_keeps_highest():
    out = cli.dedupe([f("h", "x", "low"), f("h", "x", "high"), f("h", "x", "low", port=445)])
    assert len(out) == 2 and max(o["severity"] for o in out if o["port"] is None) == "high"


def test_host_rows_scores():
    fs = [f("a", "x", "critical"), f("a", "y", "low"), f("b", "z", "medium")]
    fs[0]["tool"] = "smbaudit"
    rows = cli.host_rows(fs, [])
    assert rows[0]["host"] == "a" and rows[0]["score"] == 11 and rows[0]["critical"] == 1 and rows[0]["top"] == "x"
    assert rows[1] == dict(rows[1], host="b", score=2)


def test_load_files_dirs_jsonl(tmp_path):
    write(tmp_path, "smb.json", report("smbaudit", f("10.0.0.5", "smb-signing-not-required")))
    sub = tmp_path / "sub"
    sub.mkdir()
    write(sub, "nameres.json", report("nameresaudit", f("10.0.0.0/24", "nameres-llmnr-queries")))
    (sub / "x.jsonl").write_text(json.dumps(f("10.0.0.9", "ftp-anonymous", "medium")) + "\nnot json\n")
    write(sub, "index.json", {"steps": []})
    (sub / "broken.json").write_text("{")
    found, used = cli.load([str(tmp_path)])
    assert len(found) == 3 and len(used) == 3
    assert {x["tool"] for x in found} == {"smbaudit", "nameresaudit", "x"}


def test_end_to_end(tmp_path):
    write(tmp_path, "smb.json", report("smbaudit", f("10.0.0.5", "smb-signing-not-required")))
    write(tmp_path, "nameres.json", report("nameresaudit", f("10.0.0.0/24", "nameres-llmnr-queries", "medium")))
    out = tmp_path / "chains.json"
    assert cli.main([str(tmp_path), "-o", str(out), "-q"]) == 0
    r = json.loads(out.read_text())
    assert [x["check"] for x in r["findings"]] == ["chain-ntlm-relay-smb"]
    assert {x["host"] for x in r["results"]} == {"10.0.0.5", "10.0.0.0/24"}
    out2 = tmp_path / "all.json"
    assert cli.main(["-i", str(tmp_path / "smb.json"), "-i", str(tmp_path / "nameres.json"), "--include-findings", "-o", str(out2), "-q"]) == 0
    assert len(json.loads(out2.read_text())["findings"]) == 3


def test_errors(tmp_path):
    with pytest.raises(SystemExit):
        cli.main(["-q"])
    with pytest.raises(SystemExit):
        cli.main([str(tmp_path / "missing.json"), "-q"])
    (tmp_path / "x.json").write_text("{}")
    with pytest.raises(SystemExit):
        cli.main([str(tmp_path), "-q"])


def test_web_chains():
    assert "chain-takeover-session" not in chains(f("docs.example.com", "takeover-cname"))
    c = chains(f("docs.example.com", "takeover-cname"), f("www.example.com", "web-cookie-flags", "medium"))
    assert c["chain-takeover-session"].severity == "critical"
    c = chains(f("acme/app", "code-leak"), f("acme-backup.s3.amazonaws.com", "bucket-public-list"))
    assert c["chain-leaked-keys-cloud"].evidence["hosts"] == ["acme-backup.s3.amazonaws.com"]
    c = chains(f("api.example.com", "api-jwt-none", "critical"), f("api.example.com", "api-bfla"), f("other.example.com", "api-bola"))
    r = c["chain-api-forged-token"]
    assert r.host == "api.example.com" and r.severity == "critical"
    assert "chain-api-forged-token" not in chains(f("a.example.com", "api-jwt-none", "critical"), f("b.example.com", "api-bfla"))
    c = chains(f("api.example.com", "api-sql-error"), f("api.example.com", "api-data-exposure"))
    assert "chain-api-sqli-data" in c
    c = chains(f("example.com", "subdomain-sensitive-exposed", "low"), f("dev.example.com", "content-actuator", "medium"))
    assert "chain-exposed-internal-debug" in c
