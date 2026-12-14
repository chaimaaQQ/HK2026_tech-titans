"""Masquage des secrets avant tout stockage.

Le sujet (partie 3) impose qu'aucun secret ne soit jamais enregistre en clair :
mots de passe, jetons Bearer, cookies de session, cles d'API et cles privees
factices, sous des formes variees. On remplace chaque secret par un marqueur
`[SECRET:kind]` et on compte les remplacements par famille
(`hk_secret_redactions_total{kind="token|password|cookie|key"}`).

Toutes les expressions sont compilees une fois. Ordre important : les blocs de
cle privee et les cookies avalent des valeurs qui pourraient sinon etre
partiellement reconnues par les motifs plus generiques.
"""

from __future__ import annotations

import re

# Bloc PEM complet (cle privee, RSA/EC/OPENSSH...).
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
# En-tete Cookie / Set-Cookie : on masque toute la valeur jusqu'a la fin de ligne.
_COOKIE = re.compile(r"(?i)\b(?:set-)?cookie\s*:\s*[^\r\n]+")
# Jeton d'autorisation.
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=\-]+")
# Mot de passe / passphrase.
_PASSWORD = re.compile(
    r"(?i)\b(password|passwd|pwd|passphrase|pass)\s*[=:]\s*[^\s;,'\"\]\}]+"
)
# Cle d'API / jeton nomme.
_APIKEY = re.compile(
    r"(?i)\b(api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|token)"
    r"\s*[=:]\s*[^\s;,'\"\]\}]+"
)
# JWT autonome.
_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")
# Cles cloud / formats courants.
_AWS = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GITHUB = re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")
_SLACK = re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")


def redact_text(text: str) -> tuple[str, dict[str, int]]:
    """Retourne (texte masque, compteurs par famille)."""
    counts = {"token": 0, "password": 0, "cookie": 0, "key": 0}
    if not isinstance(text, str) or not text:
        return text, counts

    def sub(pattern: re.Pattern[str], replacement: str, kind: str, value: str) -> str:
        new_value, n = pattern.subn(replacement, value)
        if n:
            counts[kind] += n
        return new_value

    out = text
    out = sub(_PRIVATE_KEY, "[SECRET:key]", "key", out)
    out = sub(_COOKIE, "Cookie: [SECRET:cookie]", "cookie", out)
    out = sub(_BEARER, "Bearer [SECRET:token]", "token", out)
    out = sub(_JWT, "[SECRET:token]", "token", out)
    out = sub(_AWS, "[SECRET:key]", "key", out)
    out = sub(_GITHUB, "[SECRET:token]", "token", out)
    out = sub(_SLACK, "[SECRET:token]", "token", out)
    out = sub(_PASSWORD, r"\1=[SECRET:password]", "password", out)
    out = sub(_APIKEY, r"\1=[SECRET:token]", "token", out)
    return out, counts
