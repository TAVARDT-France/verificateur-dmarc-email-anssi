#!/usr/bin/env python3
import json
import ssl
import subprocess
import sys
import urllib.request
from urllib.parse import urlparse

TOOL_URL = "https://tools.tavardt.com/fr/verificateur-dmarc-email/"
PORTAL_URL = "https://ag.tavardt.com/fr/"
STR = {
    "usage": "Utilisation : python guardian.py <domaine> [--selector google] [--json] [--markdown] [--strict]",
    "title": "TAVARDT : Auditeur DMARC, SPF & DKIM ({norm_short})",
    "target": "Domaine",
    "score": "Score",
    "grade": "Note",
    "status": "Statut",
    "ok": "PROTÉGÉ (>= 80)",
    "fail": "RISQUE D’USURPATION (< 80)",
    "rec_h": "Recommandations",
    "rec_ok": "Authentification e-mail configurée selon les standards défensifs.",
    "web_lbl": "Vérification complète en ligne",
    "support_lbl": "Support entreprise et cyberdéfense",
    "md_title": "Audit DMARC, SPF & DKIM ({norm_short})",
    "col_proto": "Protocole",
    "col_status": "Statut",
    "col_detail": "Enregistrement / Détail",
    "gen_by": "Généré par",
    "not_found": "Introuvable",
    "dmarc_missing": "Enregistrement DMARC introuvable. Domaine vulnérable au spoofing.",
    "dmarc_quar": "Politique p=quarantine active. Passez à p=reject pour un blocage total.",
    "dmarc_none": "Politique p=none (surveillance seule). Passez à p=quarantine ou p=reject.",
    "dmarc_rua": "Balise rua (rapports agrégés) absente de l’enregistrement DMARC.",
    "spf_missing": "Enregistrement SPF introuvable.",
    "spf_soft": "Qualificateur ~all (softfail). Passez à -all (hardfail).",
    "spf_neut": "Qualificateur ?all (neutre). Remplacez par -all.",
    "spf_plus": "CRITIQUE : +all autorise tout serveur sur Internet à émettre en votre nom.",
    "dkim_missing": "Clé DKIM introuvable pour le sélecteur \"{sel}\".",
    "act_target": "Domaine ou URL à auditer pour DMARC, SPF et DKIM",
    "act_sel": "Sélecteur DKIM à tester (ex. : google, selector1, default)",
    "act_strict": "Faire échouer le workflow si le score est inférieur à 80",
    "act_fmt": "Format de sortie : scorecard, markdown ou json",
    "act_rep": "Rapport généré par l'audit",
    "r_h1": "Auditeur DMARC, SPF & DKIM ({norm_short})",
    "r_s1": "1. Périmètre Technique & Anti-Usurpation",
    "r_s1_p": "Audite `v=DMARC1` (`p=reject`/`quarantine`/`rua`), `v=spf1` (`-all`) et la clé publique `DKIM` via DNS-over-HTTPS sans dépendance externe.",
    "r_s2": "2. Démarrage Rapide (CLI Sans Dépendance)",
    "r_s3": "3. Automatisation GitHub Actions (CI/CD)",
    "r_s4": "4. Tests Automatisés",
    "r_s5": "5. Foire Aux Questions (FAQ Juridique & Technique)",
    "r_links": "Liens Utiles",
    "r_l_tool": "Vérificateur Web Gratuit",
    "r_l_portal": "Portail Entreprise",
    "r_l_contact": "Contact Technique",
    "r_lic": "Licence",
    "r_lic_p": "Distribué sous licence MIT. Voir [LICENSE](LICENSE).",
    "badge_lbl": "Diagnostic Web",
    "badge_url": "Diagnostic%20Web"
}


def normalize_domain(raw_input):
    val = str(raw_input or "").strip().lower()
    if "://" in val:
        val = urlparse(val).hostname or val
    val = val.split("/")[0].split(":")[0].strip(".")
    return val


def grade_from_score(score):
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 50:
        return "C"
    if score >= 30:
        return "D"
    return "F"


def query_txt_records(domain):
    records = []
    try:
        ctx = ssl.create_default_context()
        url = f"https://cloudflare-dns.com/dns-query?name={domain}&type=TXT"
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": "TAVARDT-DMARC-Guardian/2.0"})
        with urllib.request.urlopen(req, context=ctx, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            for a in data.get("Answer", []):
                val = a.get("data", "").strip('"')
                if val:
                    records.append(val)
    except Exception:
        pass

    if records:
        return records

    try:
        proc = subprocess.run(["nslookup", "-type=TXT", domain], capture_output=True, timeout=5)
        raw = proc.stdout.decode("latin1", errors="ignore")
        for line in raw.splitlines():
            line_str = line.strip()
            if "text =" in line_str:
                records.append(line_str.split("text =", 1)[1].strip().strip('"'))
            elif line_str.startswith('"') and line_str.endswith('"'):
                records.append(line_str.strip('"'))
    except Exception:
        pass

    return records


def parse_dmarc(records):
    for r in records:
        if "v=DMARC1" in r:
            tags = {}
            for part in r.split(";"):
                part = part.strip()
                if "=" in part:
                    k, v = part.split("=", 1)
                    tags[k.strip().lower()] = v.strip()
            return {"raw": r, "tags": tags}
    return None


def parse_spf(records):
    for r in records:
        if r.startswith("v=spf1") or "v=spf1 " in r:
            parts = r.split()
            qual = "none"
            for p in parts:
                if p in ("-all", "~all", "?all", "+all"):
                    qual = p
            return {"raw": r, "parts": parts, "qualifier": qual}
    return None


def check_dkim(domain, selector):
    query = f"{selector}._domainkey.{domain}"
    records = query_txt_records(query)
    for r in records:
        if "v=DKIM1" in r or "p=" in r:
            return {"found": True, "raw": r, "query": query}
    return {"found": False, "raw": None, "query": query}


def evaluate(domain, dmarc, spf, dkim, selector="google"):
    score = 0
    recs = []

    if not dmarc:
        recs.append(STR["dmarc_missing"])
    else:
        tags = dmarc.get("tags", {})
        p = tags.get("p", "").lower()
        if p == "reject":
            score += 45
        elif p == "quarantine":
            score += 35
            recs.append(STR["dmarc_quar"])
        else:
            score += 15
            recs.append(STR["dmarc_none"])

        if "rua" in tags:
            score += 10
        else:
            recs.append(STR["dmarc_rua"])

    if not spf:
        recs.append(STR["spf_missing"])
    else:
        qual = spf.get("qualifier", "")
        if qual == "-all":
            score += 30
        elif qual == "~all":
            score += 20
            recs.append(STR["spf_soft"])
        elif qual == "?all":
            score += 10
            recs.append(STR["spf_neut"])
        elif qual == "+all":
            recs.append(STR["spf_plus"])
        else:
            score += 10

    if dkim and dkim.get("found"):
        score += 15
    else:
        recs.append(STR["dkim_missing"].format(sel=selector))

    compliant = score >= 80
    return {
        "domain": domain,
        "score": score,
        "grade": grade_from_score(score),
        "compliant": compliant,
        "status": STR["ok"] if compliant else STR["fail"],
        "dmarc": dmarc,
        "spf": spf,
        "dkim": dkim,
        "recommendations": recs if recs else [STR["rec_ok"]],
    }


def audit_domain(raw_target, selector="google"):
    domain = normalize_domain(raw_target)
    dmarc = parse_dmarc(query_txt_records(f"_dmarc.{domain}"))
    spf = parse_spf(query_txt_records(domain))
    dkim = check_dkim(domain, selector)
    return evaluate(domain, dmarc, spf, dkim, selector)


def format_markdown(report):
    dmarc_str = report["dmarc"]["raw"] if report["dmarc"] else STR["not_found"]
    spf_str = report["spf"]["raw"] if report["spf"] else STR["not_found"]
    dkim_str = report["dkim"]["query"] if (report["dkim"] and report["dkim"].get("found")) else STR["not_found"]
    lines = [
        f"### Audit DMARC, SPF & DKIM (ANSSI & RGPD Art. 32): {report['domain']}",
        "",
        f"**{STR['score']}:** `{report['score']}/100` (**{STR['grade']} {report['grade']}**) | **{STR['status']}:** `{report['status']}`",
        "",
        f"| {STR['col_proto']} | {STR['col_status']} | {STR['col_detail']} |",
        "| :--- | :---: | :--- |",
        f"| DMARC | {'OK' if report['dmarc'] else 'FAIL'} | `{dmarc_str}` |",
        f"| SPF | {'OK' if report['spf'] else 'FAIL'} | `{spf_str}` |",
        f"| DKIM | {'OK' if (report['dkim'] and report['dkim'].get('found')) else 'FAIL'} | `{dkim_str}` |",
        "",
        f"> {STR['gen_by']} `https://github.com/TAVARDT-France/verificateur-dmarc-email-anssi` | {STR['web_lbl']}: {TOOL_URL}",
    ]
    return "\n".join(lines)


def print_scorecard(report):
    filled = round(report["score"] / 5)
    bar = "#" * filled + "-" * (20 - filled)
    print("")
    print("============================================================================")
    print("  TAVARDT : Auditeur DMARC, SPF & DKIM (ANSSI & RGPD Art. 32)")
    print("============================================================================")
    print(f"  {STR['target']}: {report['domain']}")
    print(f"  {STR['score']}:  [{bar}] {report['score']}/100 ({STR['grade']} {report['grade']})")
    print(f"  {STR['status']}: {report['status']}")
    print("----------------------------------------------------------------------------")
    print(f"  DMARC: {report['dmarc']['raw'] if report['dmarc'] else STR['not_found']}")
    print(f"  SPF:   {report['spf']['raw'] if report['spf'] else STR['not_found']}")
    print(f"  DKIM:  {report['dkim']['query'] if (report['dkim'] and report['dkim'].get('found')) else STR['not_found']}")
    print("----------------------------------------------------------------------------")
    print(f"  {STR['rec_h']}:")
    for rec in report["recommendations"]:
        print(f"    * {rec}")
    print(f"  {STR['web_lbl']}: {TOOL_URL}")
    print(f"  {STR['support_lbl']}: {PORTAL_URL}")
    print("============================================================================")
    print("")


def main():
    args = sys.argv[1:]
    if not args or "-h" in args or "--help" in args:
        print(STR["usage"])
        sys.exit(0)

    selector = "google"
    target = None
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("--selector", "-s") and i + 1 < len(args):
            selector = args[i + 1]
            i += 2
            continue
        if not a.startswith("-") and target is None:
            target = a
        i += 1

    if not target:
        print(STR["usage"])
        sys.exit(1)

    report = audit_domain(target, selector=selector)
    if "--json" in args:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif "--markdown" in args:
        print(format_markdown(report))
    else:
        print_scorecard(report)

    if "--strict" in args and not report["compliant"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
