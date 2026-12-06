# Auth

<!-- symsvel-brand:start -->
<p align="center">
  <a href="https://symsvel.com/"><img src="https://raw.githubusercontent.com/Symsvel-Framework/symsvel-tooling/07264829c404bcaecf1d8ce25c6a71e5beab2ae9/resources/documentation/theme/mark.png" alt="SymSvel Framework" width="48"></a>
  &nbsp;&nbsp;
  <a href="https://doc.symsvel.com/"><img src="https://raw.githubusercontent.com/Symsvel-Framework/symsvel-tooling/07264829c404bcaecf1d8ce25c6a71e5beab2ae9/resources/documentation/theme/zeko.webp" alt="Zeko, le gecko SymSvel" width="88"></a>
</p>
<p align="center"><a href="https://symsvel.com/">Site officiel</a> · <a href="https://doc.symsvel.com/">Documentation développeur</a></p>
<!-- symsvel-brand:end -->

> [!IMPORTANT]
> **Vous souhaitez utiliser SymSvel ? Rendez-vous sur [SymSvel CLI](https://github.com/Symsvel-Framework/symsvel-cli).** Ce dépôt est un **composant du framework**, pas un point d'installation autonome. Création de projets, installation des modules et mises à jour passent par la CLI. Les éventuelles commandes Composer, npm ou Symfony décrites ci-dessous concernent le travail des mainteneurs, sauf indication explicite contraire.

> [!WARNING]
> **SymSvel est en cours de développement.** Les fonctionnalités et procédures peuvent évoluer ou présenter des anomalies. **Utilisation à vos risques et périls.**

Module SymSvel (manifest schema 1).

Le module Auth ne fournit qu'un composant `back`. Il porte l'authentification des contextes BO et, lorsque l'App est installée, App, sans posséder d'écrans Svelte propres.

Les interfaces de connexion relèvent des composants BO et App correspondants. Les modalités techniques d'intégration à Symfony Security restent à définir après audit des modules existants et validation architecturale.

## Sécurité des connexions BO

Dans la distribution standard, `symsvel-framework/module-two-factor` est installé automatiquement. Après authentification du mot de passe, chaque nouvelle connexion BO exige un challenge TOTP. Si le provider de second facteur manque ou n'émet pas de challenge, Auth échoue sans créer de session. L'App conserve une politique facultative ; Google/OIDC est réservé à l'App et n'est pas fourni par ce module. Voir `docs/dev/authentication.md`.

---

## Intégration continue GitHub-hosted (22/11/2026)

La QA active de ce dépôt public (`.github/workflows/qa.yml`) utilise **GitHub-hosted Ubuntu 24.04** , et non les runners Docker du mainteneur. La matrice PostgreSQL 17, MySQL 8.4 et MariaDB 11.8 continue de fonctionner sur des services isolés et éphémères ; les tests BO sont conservés.

Les runners locaux sont réservés aux dépôts privés `symsvel-packages` et `symsvel-recipes`. Les crash-tests restent distincts de la CI.

## Licence MIT et contributions

Ce dépôt est distribué sous [licence MIT](LICENSE). Le code peut être utilisé, modifié et redistribué, y compris dans des projets commerciaux ou propriétaires, dans les conditions de cette licence (notamment la conservation de la notice de copyright et de licence).

**Contribuer :** créer un fork, puis proposer une pull request vers `dev` lorsque cette branche existe, sinon vers la branche par défaut. Expliquer la modification et fournir les tests et la documentation concernés. Les mainteneurs conservent la maîtrise des revues, des validations (CI et crash-tests), de l'intégration et des releases officielles. Une PR ne garantit pas son acceptation.

**Versions officielles :** seules les versions diffusées par l'organisation [Symsvel-Framework](https://github.com/Symsvel-Framework) sont officielles. Les forks sont libres sous MIT, mais ne doivent pas être présentés comme officiellement approuvés par les mainteneurs. Cette distinction n'ajoute aucune restriction aux droits accordés par la licence MIT sur le code.

## Participer et soutenir le projet

SymSvel est un projet en cours de développement. Pour contribuer, proposer une amélioration ou échanger avec le mainteneur : **[xavier@xavier-tezza.fr](mailto:xavier@xavier-tezza.fr)**.

SymSvel vous est utile et vous souhaitez me remercier ? **Offrez-moi une bière ! 🍺** (lien PayPal à compléter avant l'ouverture publique).

## Promotion stable (24/11/2026)

Les contraintes Composer de publication sont stables (`^1.0`), sans modifier le canal `dev`. Publier après les dépendances, leur indexation et les CI vertes. CT stable distinct.

## Promotion stable décembre 2026 / December 2026 stable promotion

FR : la distribution stable utilise des contraintes Composer sémantiques pour les contrats qualifiés, sans dépendance de développement obligatoire. Les versions minimales de cette promotion sont : `module-mails: ^1.1`, `module-settings: ^1.0.3`. Le canal dev conserve son processus de qualification native. La CI de cette PR doit résoudre les tags réels avant merge ; aucun contournement de stabilité.

EN: the stable distribution uses semantic Composer constraints for qualified contracts, with no mandatory development dependency. The minimum versions for this promotion are listed above. The dev channel retains its native qualification process. This PR must pass CI against the actual tags before merge; no stability bypass.
