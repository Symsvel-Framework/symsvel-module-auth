# Auth

Documentation admin.

### Design System BO : passe du 19/11/2026

La page publique d'activation d'invitation BO réutilise la coque `auth-shell`/`auth-card` du BO natif pour les thèmes clair et sombre. Le texte secondaire du contrôle de robustesse utilise `--bo-muted` au lieu d'un gris clair codé en dur. Le parcours d'activation, la sécurité du jeton et la soumission AJAX restent strictement inchangés. CI et CT XT exigés avant clôture.

## E-mails Auth personnalisables (qualification)

Les six modèles de sécurité sont éditables dans E-mails au BO avec les ACL Mails. Les liens de récupération, de confirmation et d'activation doivent rester présents et fonctionnels dans les deux formats de contenu. Les utilisateurs App ne peuvent pas personnaliser ces modèles système. Leur transport et la gestion des jetons restent natifs.
