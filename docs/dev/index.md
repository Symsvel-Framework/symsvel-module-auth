# Auth

Documentation développeur.


## Formulaire d'activation BO (16/11/2026)

La jauge de robustesse native se déclare avec une balise HTML complète
`<meter></meter>` pour respecter la syntaxe Svelte. Elle conserve son score
et ses textes existants ; aucune modification d'authentification ni de
contrat d'activation n'est introduite.


## URL des pages d'authentification dérivées du Setup (16/11/2026)

Les cinq anciennes définitions Settings `auth.bo_reset_url`,
`auth.app_reset_url`, `auth.bo_verify_email_url`,
`auth.bo_invitation_url` et `auth.app_invitation_url` ne sont plus
éditables. Un provider Auth vide est conservé temporairement afin que
`symsvel:settings:sync` puisse retirer les cinq clés du catalogue/BDD
selon l'ADR cycle de vie des paramètres. Un `AuthPageUrls` commun
construit tous les liens à partir de `SYMSVEL_BO_DOMAIN` publié par
Setup ou Tooling, sans ouvrir `.symsvel/project.json` depuis PHP-FPM et
sans confiance dans `Host` HTTP. App et BO possèdent chacun leurs routes.

Par défaut, l'origine est `https://bo.<domaine>` ou
`https://app.<domaine>`. Pour un hébergement aux domaines différents,
les variables de déploiement `SYMSVEL_BO_ORIGIN` (déjà utilisée par
`TrustedBoOrigin`) et `SYMSVEL_APP_ORIGIN` peuvent fixer les origines
complètes. Elles exigent HTTPS en production, sans chemins, requêtes ou
identifiants. En `dev`, une origine HTTP explicite est autorisée
uniquement pour le sous-domaine du projet enregistré par Setup.
Aucune URL arbitraire ne peut être sauvée depuis le BO.

Les pages BO de récupération et de vérification doivent être
présentes dans l'interface hôte avant qu'un mail y conduisant soit
émis ; cette passe fixe la génération d'URL, sans présumer de la
disponibilité des pages UI. La QA couvre les origines et refus
de domaines malformés, et le CT XT doit confirmer les parcours.


### Tests de distribution (16/11/2026)

Les tests d'envoi `PasswordResetDispatchTest` et
`EmailVerificationDispatchTest` utilisent à présent la génération
d'URL basée sur le domaine runtime, sans paramètres Auth en BDD.
Ils sélectionnent explicitement `mails.transport=mailpit`, conformément
au nouvel envoi sans fallback de Mails. Les scénarios de domaine
manquant échouent avant toute réservation de quota ou recherche de compte.


### Schéma des liens en développement local (16/11/2026)

Sans origine de déploiement explicite, `AuthPageUrls` choisit
`http://` pour les domaines de Setup terminant en `.localhost`,
`.local` ou `.test` lorsque `APP_ENV=dev`. Les autres domaines
et les environnements de production restent en HTTPS. Le développeur
peut forcer une origine HTTPS locale via la configuration de
déploiement `SYMSVEL_BO_ORIGIN` / `SYMSVEL_APP_ORIGIN`.
Le choix ne dépend jamais du `Host` de la requête reçue.


### Origines explicites de production sans domaine local (16/11/2026)

Une origine HTTPS de déploiement fournie explicitement par
`SYMSVEL_BO_ORIGIN` ou `SYMSVEL_APP_ORIGIN` est suffisante pour le
contexte concerné. En production, ce cas ne nécessite pas de recopier
`SYMSVEL_BO_DOMAIN` depuis le Setup local. Le domaine de base reste
obligatoire si le contexte n'a aucune origine explicite et pour
valider les dérogations HTTP de développement. La configuration
continue de refuser chemins, credentials et query strings.

## Fallback des libellés BO (17/11/2026)

Les libellés français sont la valeur de repli lorsque la langue d'interface n'a pas encore de traduction disponible ; l'anglais reste servi pour `en`. Les codes ISO enregistrés en base ne changent pas. Cette correction ne crée pas d'éditeur de traductions ni de lecteur de fichiers dynamiques ; le déploiement d'un tel mécanisme relève du chantier i18n dédié. Tests FR, EN et locale non traduite ajoutés ; CI et crash-test local à confirmer.


## Dictionnaires Auth BO et App (18/11/2026)

Auth est propriétaire des textes d'authentification des deux interfaces. Les fichiers `bo/src/lib/translations/<lang>.ts` et `app/src/lib/translations/<lang>.ts` fournissent les valeurs FR/EN, y compris les listes de robustesse via des clés numériques `strengthLevels.0` etc. Tooling les installe en `lib/translations/auth/<lang>.ts`, puis les persiste dans Languages avec les clés `bo.auth.*` et `app.auth.*`. Les écrans hôtes restent consommateurs et ne deviennent pas propriétaires de ces chaînes. CI et CT XT requis.


### Connexion native du BO (18/11/2026)

La page `/login` est hébergée dans le Svelte BO, mais ses libellés fonctionnels appartiennent au module Auth. Le module fournit des clés `bo.auth.signIn.*` dans ses dictionnaires BO FR/EN. La clé ancienne `bo.auth.login` du formulaire d'activation reste distincte, afin d'éviter tout conflit texte/objet avec `bo.auth.signIn.*`. Aucun texte de connexion n'est attribué à `bo.system`.


### Dashboard App : séparation des propriétaires

Les libellés du tableau de bord générique (`dashboard`, `loggedIn`) ont été retirés des dictionnaires Auth et placés sous `app.system.dashboard.*` dans le Svelte App. Les fonctions de connexion, récupération et déconnexion restent des clés `app.auth.*`. Les textes de repli historiques du helper Auth sont temporairement conservés pour les projets non encore synchronisés.

### Shell natif BO et Auth

Les actions de session du shell (`logout`, `checking`) sont propriété du module Auth malgré leur affichage dans la navigation native BO. Les clés `bo.auth.session.*` figurent dans les dictionnaires BO et sont consommées par le shell. Les dictionnaires natifs `system` ne doivent pas absorber de textes fonctionnels Auth.

Les assertions de dictionnaires vérifient explicitement les libellés du shell attribués à ce module, en plus de l'alignement des clés FR/EN. Le shell reste un consommateur des traductions et conserve ses fallbacks natifs.

## Branding et sécurité

Les écrans du module lisent le nom public avec `getProjectBrand()` du composant hôte BO/App et affichent `$brandName`. Le layout effectue la requête ; le module ne crée ni état de branding ni requête indépendante. Le nom de repli est géré par l'hôte. L'intégration au composant hôte est vérifiée par la QA ; le CT doit vérifier les en-têtes et titres avec un nom de projet personnalisé. La QA PHP exécute également `composer audit --locked` après installation, sans exclusion d'avis.

## Politique des nouveaux mots de passe

`Identity\\NewPasswordPolicy` centralise la validation serveur des nouveaux mots de passe : 12 points de code Unicode minimum, une majuscule (`Lu`), une minuscule (`Ll`), un chiffre (`Nd`) et un symbole ou signe de ponctuation (`P`/`S`). Le plafond de 1024 octets UTF-8 et l'absence de NUL restent des garde-fous techniques. Les contrôleurs et services de finalisation d'invitation BO/App et de réinitialisation valident cette politique avant consommation du jeton. Les mots de passe existants restent utilisables en connexion. Admins et Users consomment cette même politique pour les écritures de nouveaux mots de passe. Le composant hôte `PasswordFeedback` présente les cinq critères et une force indicative, avec validation côté client et serveur. Les anciennes descriptions de la jauge `meter` et de la seule longueur UTF-8 sont historiques et remplacées par ce contrat. Tests : classes Unicode, limites et parcours transactionnels. CI et CT XT restent nécessaires.

## Traitement des données d'authentification App (28/11/2026)

`AppPrincipalSecurityData` possède la vérification de sessions actives et la suppression des jetons/invitations liés à un ID App. L'effacement exige la transaction partagée et le verrou d'identité déjà acquis par Users ; aucune transaction imbriquée, aucune table BO touchée. Les extensions Auth (ex. TwoFactor) déclarent un `AppPrincipalSecurityContributor` tagué `symsvel.auth.app_principal_security_contributor`, propriétaire de ses tables ; une exception annule l'ensemble. Le manifest déclare également les deux tables natives App invitations et changements d'email. Les limites de réinitialisation non liées à un ID restent gérées par leur politique d'expiration propre.

`TransactionalPrincipalStatus` est le contrat optionnel du propriétaire d'identité pour relire/verrouiller un compte actif dans la transaction Auth. ContextIdentityProvider le relaie ; les anciens propriétaires conservent isActive. PasswordLogin App réévalue le statut avant émission lorsque le contrat est disponible. Users fournira le verrou de ligne natif et TwoFactor l'utilisera avant création/consommation de challenge, afin de ne pas recréer des secrets après neutralisation. Les tests Auth couvrent le refus de session et le rollback des contributeurs ; l'ordre des verrous réel sera testé lors de l'intégration Users/TwoFactor.

Le bundle enregistre explicitement le contrat `TransactionalPrincipalStatus` et le service `AppPrincipalSecurityData` sous leurs noms qualifiés, vérifiés par le test de conteneur.

## English interface fallback (2026-11-29)

Native French and English copy follows the requested normalized language, with English for unsupported locales. Module-owned dictionary keys and generated project overrides keep their existing priority. No account preference, API error code, permission or database value changes. Local CT is required.

### Auth App dictionary distribution

The module manifest explicitly declares the existing App component so Tooling inventories and distributes its Auth dictionaries, as already documented above. Auth remains the owner of the App authentication labels; no new route or runtime authentication behavior is introduced by the manifest change. The cross-repository native dictionary CI verifies that `app.auth` is actually collected.

## Qualification Composer de la connexion externe / External login Composer qualification

FR : la branche isolée `feat/external-app-login` déclare le même alias de série `1.1.x-dev` que `dev`. Le fixture natif Google Login peut ainsi résoudre la contrainte Admins `^1.1` en même temps que l'alias racine temporaire `dev-dev` requis par Users et Google Login. La vraie résolution Composer du projet complet vérifie ces contraintes sans modifier celles des modules. Aucun changement du code runtime ni des versions publiées ; retirer l'alias spécifique à la branche lors de l'intégration finale.

EN: the isolated `feat/external-app-login` branch declares the same `1.1.x-dev` series alias as `dev`. The native Google Login solver fixture can combine the Admins `^1.1` constraint with the temporary root `dev-dev` alias required by Users and Google Login. The full Composer graph verifies these requirements without relaxing module constraints. No runtime or published version change; remove the feature-specific alias during final integration.

## Personnalisation des modèles Auth (branche de qualification)

Les six modèles natifs (réinitialisation, vérification, invitations BO/App) déclarent leur variable URL obligatoire dans les corps HTML et texte. L'objet reste libre. Le moteur restreint de Mails valide le lien fonctionnel HTML et le jeton texte ; aucune modification des chemins Twig, des jetons, de leur expiration ou des services d'envoi. Les modèles restent exclus de la personnalisation App (scope none) : uniquement les administrateurs autorisés par les ACL Mails peuvent éditer leur contenu. Les clés bo.auth.mailTemplates.* et bo.auth.mailVariables.* sont déclarées en FR/EN par Auth. Les tests qualifient les sources natives des douze variantes, les métadonnées, les traductions et le rejet de la suppression d'un lien indispensable. Mails est désormais intégré à `dev` ; Auth exige `dev-dev` pour Mails et conserve la contrainte temporaire Settings dev. La CI Auth doit qualifier cette résolution avant promotion sur `dev`, puis Users et le Back assemblé doivent être qualifiés sur le canal dev. Avant publication, remplacer les contraintes temporaires par les versions stables qualifiées, après CT utilisateur et CI vertes.
