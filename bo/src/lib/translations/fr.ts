export default {
  "title": "Activer mon compte administrateur",
  "introduction": "Créez votre mot de passe pour confirmer votre adresse e-mail.",
  "password": "Nouveau mot de passe",
  "confirmation": "Confirmer le mot de passe",
  "minimum": "12 caractères minimum, majuscule, minuscule, chiffre et caractère spécial.",
  "strength": "Force du mot de passe (indicative)",
  "strengthHint": "Une phrase longue et variée est recommandée.",
  "submit": "Activer mon compte",
  "busy": "Activation…",
  "done": "Votre compte est activé. Vous pouvez maintenant vous connecter.",
  "login": "Aller à la connexion",
  "mismatch": "Les deux mots de passe ne correspondent pas.",
  "invalidPassword": "Respectez les critères du nouveau mot de passe.",
  "invalidToken": "Lien d’invitation invalide ou manquant.",
  "expired": "Ce lien est invalide, expiré ou déjà utilisé.",
  "failure": "L’activation est momentanément impossible.",
  "strengthLevels": {
    "0": "Aucune saisie",
    "1": "Très faible",
    "2": "Faible",
    "3": "Moyenne",
    "4": "Bonne"
  },
  "signIn": {
    "title": "Connexion",
    "intro": "Connectez-vous à l’administration.",
    "email": "Adresse e-mail",
    "password": "Mot de passe",
    "busy": "Connexion…",
    "submit": "Se connecter",
    "invalidCredentials": "Identifiants incorrects.",
    "failure": "Connexion impossible pour le moment."
  },
  "session": {
    "logout": "Déconnexion",
    "checking": "Vérification de la session…"
  },
  "mailTemplates": {
    "bo": {
      "password_reset": "Réinitialisation du mot de passe administrateur",
      "email_verification": "Vérification de l’adresse e-mail administrateur",
      "admin_invitation": "Invitation administrateur"
    },
    "app": {
      "password_reset": "Réinitialisation du mot de passe utilisateur",
      "email_verification": "Vérification de l’adresse e-mail utilisateur",
      "user_invitation": "Invitation utilisateur"
    }
  },
  "mailVariables": {
    "resetUrl": "Lien à usage unique de réinitialisation du mot de passe",
    "verificationUrl": "Lien à usage unique de confirmation de l’adresse e-mail",
    "invitationUrl": "Lien à usage unique d’activation du compte"
  }
} as const;
