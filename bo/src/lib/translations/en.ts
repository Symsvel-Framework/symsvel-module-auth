export default {
  "title": "Activate administrator account",
  "introduction": "Set a password to verify your email address.",
  "password": "New password",
  "confirmation": "Confirm password",
  "minimum": "At least 12 characters, uppercase, lowercase, digit and special character.",
  "strength": "Password strength (estimate)",
  "strengthHint": "A long passphrase with varied characters is recommended.",
  "submit": "Activate account",
  "busy": "Activating…",
  "done": "Your account is now active. You can sign in.",
  "login": "Go to sign in",
  "mismatch": "Passwords do not match.",
  "invalidPassword": "Meet the new password requirements.",
  "invalidToken": "Invitation link is missing or invalid.",
  "expired": "This link is invalid, expired or has already been used.",
  "failure": "Account activation is currently unavailable.",
  "strengthLevels": {
    "0": "Empty",
    "1": "Very low",
    "2": "Low",
    "3": "Moderate",
    "4": "Good"
  },
  "signIn": {
    "title": "Sign in",
    "intro": "Sign in to the administration panel.",
    "email": "Email address",
    "password": "Password",
    "busy": "Signing in…",
    "submit": "Sign in",
    "invalidCredentials": "Invalid credentials.",
    "failure": "Sign-in is currently unavailable."
  },
  "session": {
    "logout": "Log out",
    "checking": "Checking session…"
  },
  "mailTemplates": {
    "bo": {
      "password_reset": "Administration password reset",
      "email_verification": "Administrator email verification",
      "admin_invitation": "Administrator invitation"
    },
    "app": {
      "password_reset": "Application password reset",
      "email_verification": "Application email verification",
      "user_invitation": "Application user invitation"
    }
  },
  "mailVariables": {
    "resetUrl": "One-time password reset link",
    "verificationUrl": "One-time email confirmation link",
    "invitationUrl": "One-time account activation link"
  }
} as const;
