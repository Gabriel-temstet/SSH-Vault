# SSHVault — client SSH multi-onglets avec coffre chiffré

Équivalent MTPuTTY / Termius : onglets, arborescence de serveurs par groupe, recherche,
rebond (ProxyJump), clé privée / mot de passe / agent SSH, commande de démarrage.
Windows, macOS, Linux — AMD64 et ARM64 (Python 3.10+ ou binaire autonome).

## Lancer
    pip install -r requirements.txt
    python app.py            # ouvre le navigateur sur http://127.0.0.1:<port>/#<jeton>
Options : `--port N`, `--home DOSSIER`, `--no-browser`.
Double-clic sur un hôte = nouvel onglet. Ctrl+Maj+C / Ctrl+Maj+V = copier / coller.

## Binaires (un par plateforme)
    pip install pyinstaller && pyinstaller sshvault.spec      # -> dist/sshvault(.exe)
Le workflow `.github/workflows/build.yml` produit les 6 binaires (linux/windows/macos × amd64/arm64)
sur tag `v*` ou lancement manuel. Un binaire se compile sur son propre OS/architecture.

## Sécurité
- Tout (hôtes, mots de passe, clés privées, passphrases, empreintes) est dans UN fichier `vault.enc` :
  scrypt (N=2^17, r=8, p=1) → AES-256-GCM, sel aléatoire, nonce neuf à chaque écriture,
  écriture atomique + `.bak`. Altération détectée (authentification GCM).
- Dossier du coffre : `%APPDATA%\SSHVault` · `~/Library/Application Support/SSHVault` · `~/.config/sshvault`.
- Les secrets ne quittent jamais le serveur Python : l'interface ne reçoit que « un secret existe ».
- Serveur lié à 127.0.0.1 uniquement, jeton aléatoire par lancement (dans le fragment d'URL, retiré de
  l'historique), contrôle Host/Origin (anti DNS-rebinding / CSRF), CSP stricte, frein anti brute-force.
- Empreintes d'hôtes : mémorisées à la 1re connexion (TOFU) ; si elles changent, connexion refusée.
- Verrouillage automatique après 15 min d'inactivité (sans session ouverte), bouton Verrouiller/Quitter.
- Limites : un mot de passe maître perdu = coffre irrécupérable ; Python ne peut pas effacer
  garantiment les secrets de la RAM ; le coffre protège au repos, pas contre un malware actif sur la machine.

## Tests
    python tests/e2e.py   # faux serveur SSH : session, TOFU, MITM, chiffrement, altération, changement de mot de passe

## Pistes suivantes
SFTP / transfert de fichiers, redirections de ports, fenêtre native (pywebview), import PuTTY/MobaXterm.
