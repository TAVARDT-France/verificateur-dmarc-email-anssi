<p align="center">
  <a href="https://ag.tavardt.com/fr/">
    <img src="https://ag.tavardt.com/assets/img/tavardt-banner.png" alt="TAVARDT" width="1024" />
  </a>
</p>

# Auditeur DMARC, SPF & DKIM (ANSSI & RGPD Art. 32)

[![CI](https://github.com/TAVARDT-France/verificateur-dmarc-email-anssi/actions/workflows/ci.yml/badge.svg)](https://github.com/TAVARDT-France/verificateur-dmarc-email-anssi/actions/workflows/ci.yml)
[![TAVARDT Diagnostic Web](https://img.shields.io/badge/TAVARDT-Diagnostic%20Web-1e00ff.svg)](https://tools.tavardt.com/fr/verificateur-dmarc-email/)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Recommandations de l’ANSSI sur la sécurisation de la messagerie (DMARC p=reject, SPF, DKIM) et Article 32 du RGPD en France.

***

## 1. Périmètre Technique & Anti-Usurpation

Audite `v=DMARC1` (`p=reject`/`quarantine`/`rua`), `v=spf1` (`-all`) et la clé publique `DKIM` via DNS-over-HTTPS sans dépendance externe.

***

## 2. Démarrage Rapide (CLI Sans Dépendance)

```bash
python guardian.py votre-domaine.fr
python guardian.py votre-domaine.fr --selector google --markdown --strict
```

```text
============================================================================
  TAVARDT : Auditeur DMARC, SPF & DKIM (ANSSI & RGPD Art. 32)
============================================================================
  Domaine: votre-domaine.fr
  Score:  [####################] 100/100 (Note A+)
  Statut: PROTÉGÉ (>= 80)
============================================================================
```

***

## 3. Automatisation GitHub Actions (CI/CD)

```yaml
name: DMARC & SPF Audit
on: [push, pull_request]

jobs:
  email-auth:
    runs-on: ubuntu-latest
    steps:
      - uses: TAVARDT-France/verificateur-dmarc-email-anssi@v1
        with:
          target: votre-domaine.fr
          selector: "google"
          strict: "true"
          format: "markdown"
```

***

## 4. Tests Automatisés

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

***

## 5. Foire Aux Questions (FAQ Juridique & Technique)

### 1. Comment cet audit s’aligne-t-il sur les guides de l’ANSSI ?

L’ANSSI recommande le déploiement conjoint de SPF (`-all`), DKIM et DMARC (`p=reject` avec `rua=`) pour bloquer l’usurpation d’identité (FOVI/BEC).

### 2. Pourquoi `p=none` obtient-il moins de points que `p=reject` ?

`p=none` observe sans bloquer les e-mails frauduleux ; `p=reject` impose le rejet complet.

### 3. Faut-il installer `dnspython` ?

Non. Les requêtes passent par DNS-over-HTTPS avec la bibliothèque standard Python uniquement.

### 4. Comment tester un sélecteur DKIM précis ?

Utilisez `--selector google`, `--selector selector1` ou votre sélecteur personnalisé.

### 5. Peut-on bloquer un workflow GitHub Actions si le score est insuffisant ?

Oui, avec `strict: "true"` pour échouer sous 80/100.

***

## Liens Utiles

* **Vérificateur Web Gratuit:** https://tools.tavardt.com/fr/verificateur-dmarc-email/
* **Portail Entreprise:** https://ag.tavardt.com/fr/
* **Contact Technique:** https://ag.tavardt.com/fr/contact/

***

## Licence

Distribué sous licence MIT. Voir [LICENSE](LICENSE).

© 2027 TAVARDT. Tous droits réservés.
