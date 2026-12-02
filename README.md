# security-skills

Toolkit Python d’**audit sécurité défensif** + skill Cursor réutilisable dans tes projets.

Commande principale : **`thtest`**

## Ce que ça fait

Lance plusieurs scanners automatisés puis génère un **rapport d’audit** (Markdown + JSON) :

| Scanner | Rôle |
|---------|------|
| `secrets` | Clés API, tokens, mots de passe, clés privées |
| `dangerous_patterns` | `eval`/`exec`, pickle, `shell=True`, sinks XSS, `curl \| sh` |
| `sensitive_files` | `.env`, PEM, keystores, credentials |
| `dependencies` | Manifests + `pip-audit` / `npm audit` si dispo |
| `insecure_config` | DEBUG, CORS `*`, TLS verify off, Docker privileged |

## Installation

```bash
cd ~/dev/security-skills
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
# optionnel pour plus de profondeur
pip install pip-audit bandit
```

## Usage

```bash
# audit du dossier courant
thtest . -o reports

# audit d’un autre projet
thtest /chemin/vers/projet -o /chemin/vers/projet/reports --basename mon-audit

# un seul scanner
thtest . --scanner secrets

# échouer (exit 1) dès qu’il y a du high+
thtest . --fail-on high
```

Sans installation (depuis le repo) :

```bash
cd ~/dev/security-skills
PYTHONPATH=. python3 thtest . -o reports
```

Sorties :
- `reports/audit.md` — rapport humain
- `reports/audit.json` — findings machine-readable

## Smoke test

```bash
thtest tests/fixtures/vulnerable_sample -o reports --basename fixture-audit --stdout
```

## Skill Cursor

- Projet : `.cursor/skills/security-audit/SKILL.md`
- Personnel (tous tes projets) : skill `security-audit` dans ton Agent Store

Demande à l’agent : *« lance thtest / un security audit sur ce projet »* — il doit exécuter `thtest` et te résumer le rapport.

## Étendre

Ajoute un fichier dans `security_audit/scanners/`, enregistre-le dans `scanners/__init__.py` (`SCANNERS`), et documente-le dans le skill.
