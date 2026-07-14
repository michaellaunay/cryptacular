# Fil de l'eau

Journal au fil de l'eau des travaux sur ce dépôt, du plus récent au plus ancien.
English version: [`../en/worklog.md`](../en/worklog.md).

## 2026-07-14

- Création du paquet : réécriture drop-in de cryptacular 1.x. Backends :
  `bcrypt` (PyCA) et `hashlib.pbkdf2_hmac` ; `cryptacular.core` conservé de
  l'original (MIT) ; `cryptacular.crypt` gardé avec garde-fou (module
  `crypt` de la stdlib supprimé en Python 3.13).
- Génération de `parity_vectors.json` depuis le module historiquement
  déployé : le `_bcrypt.abi3.so` déployé (`crypt_rn`) produit des hashes
  identiques octet pour octet à cette implémentation sur sels partagés pour
  6 mots de passe (ascii, unicode, vide, > 72 octets) ; 3 vecteurs PBKDF2
  authentiques reproduits à l'identique.
- Suite de 20 tests verte sur Python 3.12 ; la CI couvre 3.12 et la cible
  legacy 3.6 (`bcrypt==3.2.2`).
