# 03 — Sécurité

> Les analyses formelles vivent à côté de ce chapitre : le
> **[modèle de menaces STRIDE](../security/fr/STRIDE_THREAT_MODEL.fr.md)** parcourt chaque
> catégorie avec le contrôle qui y répond, et le
> **[registre OWASP ASVS 5.0 (Rust)](../security/fr/ASVS_RUST.fr.md)** relie chaque exigence de
> niveau 2 à son mécanisme et à son test.

Vectispire est un outil de sécurité, ce qui ne le rend pas automatiquement invulnérable : cela le
rend **intéressant à attaquer**. Il détient des clés de déploiement, pilote Docker ou Kubernetes,
affiche des données issues de dépôts hostiles et rend des verdicts de conformité qu'un attaquant a
intérêt à fausser.

## Garanties de compilation et de mémoire

Dans Vectispire 2.0.0, les règles fondamentales de sûreté sont imposées par le compilateur :

- **`#![forbid(unsafe_code)]`** sur l'ensemble des 14 crates du workspace, et
  `overflow-checks = true` dans `[profile.release]` pour le plan de contrôle et l'agent.
- **Aucun panic en production** : `[workspace.lints.clippy]` interdit `unwrap_used`, `expect_used`,
  `panic`, `todo`, `unimplemented`, `dbg_macro`, `print_stdout`, `print_stderr` et `mem_forget`.
- **Un unique type secret (`vectispire_kernel::secret::Secret`)** : encapsule `Zeroizing<String>`,
  masque `Debug` en `<redacted>`, n'implémente pas `Display`, impose `.expose()` pour la lecture,
  efface la mémoire à la destruction (`zeroize`) et fournit `Secret::matches` comparant les empreintes
  SHA-256 en temps constant via `subtle`.
- **Tous les 14 crates activent `#![warn(unreachable_pub)]`** afin que la surface publique de chaque
  crate soit délibérée.

## Actifs sensibles et protection

| Actif | Emplacement / Garde | Mécanisme de protection |
|---|---|---|
| Clés SSH, jetons HTTPS, jetons de forges, clé(s) de signature de documents, secrets TOTP et codes de secours, secrets trackers/notifications, clé OpenAI, en-tête SIEM, extraits ASVS, échanges de suggestions de checklists | **14 magasins scellés** (`encryption_census::Store::ALL`) | AES-256-GCM (`v2:`, `SecretCipher`) lié à un `Context` de ligne (`ssh_key:<id>`, `scan:<id>:asvs_excerpts`, …) ou délégué à **HashiCorp Vault Transit** (`vault:v1:`, `Kms`), vérifié au démarrage (`Transit::start`) et recensé sur `GET /actuator/encryption` |
| `ENCRYPTION_KEY` / jeton Vault | Environnement ou `/run/secrets/*` (`*_FILE`) | `EncryptionKey` implémente `ZeroizeOnDrop` avec `Debug` masqué ; rotation via `vectispire reseal-secrets` ; jeton Vault entretenu chaque minute (tâche `vault-token` : relecture du fichier + `renew-self`) |
| Mots de passe & MFA | `t_user`, `t_mfa_challenge` | Argon2id (`m=19 Mio, t=2, p=1`) sous sémaphore ; `NewPassword::parse` impose 12+ caractères, rejette 46 296 mots de passe SecLists hors ligne, mots contextuels et fichier HIBP hors ligne optionnel (`VECTISPIRE_BREACHED_PASSWORDS_FILE`) ; second facteur dû par **tous les rôles sauf le compte simple** — développeurs compris, dont un mot de passe volé ne doit signer ni demandes de triage, ni tickets, ni dépôts enregistrés (`Role::owes_second_factor`, `Standing::EnrolmentRequired` / `t_session.second_factor` ; une authentification unique sans le second facteur du fournisseur est refusée) |
| Exécution Docker / Kubernetes | `vectispire-scanning` (`ContainerExecutor`) | `docker-socket-proxy` ou Pod Security `restricted` ([0018](decisions/0018-the-docker-socket-is-never-mounted.md), [0045](decisions/0045-on-a-cluster-without-docker-agents-run-each-scanner-as-a-pod.md)) ; `cap_drop ALL`, `no-new-privileges`, racine en lecture seule, jamais uid 0, réseau coupé sauf Syft/Grype |
| Journal d'audit | `t_audit_log`, `t_audit_held`, `VECTISPIRE_AUDIT_MIRROR`, `t_audit_anchor` | Chaîne de hachage SHA-256 sérialisée sous verrou de ligne `t_audit_chain_head` ; l'entrée d'un geste de gouvernance (triage, exceptions, règles de triage, comptes et leurs demandes, clés d'API) mise en attente dans la transaction même du geste (`t_audit_held`, V19) et chaînée juste après son commit, ou dans la minute par `audit-held` si le processus s'est arrêté ; miroir JSON externe écrit après commit, ancrage TSA RFC 3161 (`audit-anchoring`), vérification hors ligne via `vectispire-verify`, effacement RGPD en place (`erased_by`) |

## Frontières de confiance

```mermaid
flowchart LR
    subgraph hostile["Données non maîtrisées"]
        CODE["Code source & images analysés"]
        FEED["Flux de vulnérabilités, forges, trackers, IA"]
    end
    subgraph proc["vectispire-server — détient ENCRYPTION_KEY / jeton Vault"]
        APP["Routes Axum, pipeline & services<br/>Caller&lt;R, A&gt;, Visibility, CSP"]
        PIN["PinnedSender & OutboundGuard<br/>DNS épinglé par requête, sans redirection"]
    end
    subgraph scan["vectispire-scanning / vectispire-agent — JAMAIS le stockage"]
        EXEC["Conteneurs éphémères<br/>cap_drop ALL, non-root, réseau coupé"]
    end
    subgraph edge["Périphérie"]
        USER["Navigateur (Dioxus 0.7 WASM)"]
        CI["Pipeline CI / SCIM — clé restreinte"]
        AGENT["Agent distant — Ed25519 + X25519"]
        AUD["Auditeur — vectispire-verify (hors ligne)"]
    end

    CODE --> EXEC
    EXEC -->|"résultats = données typées (signées Ed25519)"| APP
    APP -->|"HTTPS / TLS épinglé (secrets scellés X25519)"| AGENT
    FEED -->|"filtré & épinglé"| PIN --> APP
    APP -->|"CSP : base-uri 'none', style-src 'self', wasm-unsafe-eval"| USER
    CI --> APP
    APP -->|"archives signées, DSSE & journal d'audit"| AUD
```

## Authentification, visibilité et confinement 404 furtif

1. **Admission typée des routes (`auth::Caller<R, A>`)** : chaque handler déclare son exigence de
   rôle `R` (`Administrator`, `GovernanceReader`, `SecurityLead`, `AuditLogReader`, `AnyAccount`, …) et son
   type d'identifiant `A` (`SessionOnly` par défaut, ou `ReadScope` / `ScanScope` / `ExportScope`
   pour une clé API). Tout handler sans `Caller` doit figurer dans `routes::ANONYMOUS`, vérifié
   contre le routeur réel par `tests/http.rs`.
2. **404, jamais 403, pour la visibilité des cibles** : `Visibility` réalise l'intersection des
   attributions directes et d'équipes du compte (y compris les attributions de projets résolues par
   requête) avec la restriction de la clé API. Une cible hors périmètre répond **404**, indiscernable
   d'une absence. `tests/http.rs` (`every_target_route_resolves_visibility`) lit les extracteurs de
   chaque route dans le routeur lui-même : une route qui prend un paramètre de chemin ou de requête
   d'un appelant susceptible de ne pas voir toutes les cibles prend cet appelant comme `Scoped<R>`,
   dont la visibilité est résolue à l'admission de la requête — ou est nommée, avec sa raison, comme
   valable pour toute l'installation. Toutes ces routes prennent `Scoped` : aucune liste n'excuse un
   gestionnaire écrit avant lui.
3. **Confinement furtif de `Role::AuditReader`** : un `AuditReader` consulte le journal d'audit,
   vérifie la chaîne, télécharge le dossier d'audit, lit le rapport de couverture des scans (noms et
   dates uniquement, aucun constat) et ce que l'installation exécute, et gère son propre compte
   (`Requirement::OPEN_TO_THE_AUDIT_READER`).
   Toute autre route répond **`404 no-such-route`**, journalisée `ACCESS_DENIED`.
4. **Ce que l'installation dit d'elle-même (`/api/v1/transparency`, `InstallationReader`)** : tout
   compte et le lecteur d'audit lisent le build, le schéma, les images d'analyseurs et leur
   isolement. Deux détails cartographient le réseau ou désignent les défauts publiés à essayer :
   `transparency::Detail` les réserve aux rôles d'administration et au lecteur d'audit — le registre
   d'où une image d'analyseur est mise en miroir, et la version exacte de la base (les autres lisent
   l'image sans son registre et la version majeure). Le dossier signé coûte une signature et la
   lecture de chaque SBOM : cinq par compte en dix minutes, comptés entre instances
   (`Ceiling::TRANSPARENCY_DOSSIER`, `429`).
5. **Un paramètre qui désigne une destination se lit en administrateur** : les destinataires des
   alertes (`notification_mail_to`), le compte du tracker (`ticket_user`) et l'URL compatible OpenAI
   (`ai_review_openai_url`) sont `Sensitivity::Secret` comme les URL de webhooks — qui lit les
   paramètres n'apprend ni qui est alerté ni où partent les constats.
6. **Limitation de débit multi-instance** : les échecs de connexion sont comptés dans
   `t_login_attempt` avant vérification (délai Argon2 uniforme sur utilisateur inconnu), les webhooks
   partagent des fenêtres fixes dans `t_rate_window`, les jetons porteurs refusés déclenchent
   `bearer_ceiling` (60 en 5 min par IP ou `/64` IPv6) et `VECTISPIRE_TRUSTED_PROXIES` encadre
   `X-Forwarded-For` par famille d'adresses exacte.

## Épinglage SSRF / DNS-rebinding et isolement de l'agent et du vérificateur

- **Défense SSRF et DNS-rebinding (`PinnedSender` + `OutboundGuard`)** : `Guard` valide les URL et
  chaque adresse IP résolue contre `ReservedEndpoints` (démon Docker, base de données, API
  Kubernetes, plages de métadonnées, link-local, loopback selon `Policy`). `PinnedSender`
  (`OutboundPost`, `OutboundHttp`, `OutboundDownload`, `OutboundBinary`) construit un client HTTP
  jetable épinglé aux seules adresses IP vérifiées, sans redirection, sans proxy ambiant, avec corps
  et délais bornés et autorités privées exclusives via `PinnedCa`. ClamAV (`antivirus::clamd`,
  analysant tout téléversement avant lecture ou stockage) et SIEM TLS (`syslog`) appliquent les mêmes
  gardes. Les sous-commandes CLI (`migrate` et `reseal-secrets`) instancient le même garde
  `Outbound` + `SystemResolver` pour joindre Vault Transit.
- **Isolement de l'agent (`vectispire-agent` et `vectispire-scanning`)** : aucun des deux crates n'a
  de chemin vers `vectispire-storage` ni aucun pilote SQL (`vectispire-agent/tests/isolation.rs` et
  `deny.toml`, [0003](decisions/0003-long-polling-for-agents.md)). Les identifiants délégués sont
  scellés par scan pour la clé publique éphémère X25519 vérifiée de l'agent, et résultats/échecs sont
  signés avec sa clé Ed25519 épinglée. Le HTTP en clair est refusé hors loopback.
- **Isolement du vérificateur hors ligne (`vectispire-verify`)** : `vectispire-verify/tests/footprint.rs`
  prouve que le vérificateur ne lie ni pilote SQL, ni runtime Tokio, ni pile HTTP, ni TLS. Les
  auditeurs vérifient exports signés, dossiers de conformité, chaînes d'audit et jetons RFC 3161 à
  partir d'une clé publique épinglée.
- **Content Security Policy** : `headers::security_headers` émet `base-uri 'none'`,
  `style-src 'self'`, `script-src 'self' 'wasm-unsafe-eval'`, `frame-ancestors 'none'`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` et `Cache-Control: no-store` sur `/api/`,
  `/scim/`, `/actuator/` et `/v3/api-docs` — une liste SCIM de tous les comptes ou le recensement des clés ne doit
  pas plus rester dans le cache d'un proxy partagé qu'une réponse d'API.
  Aucun composant n'émet `<style>` ni attribut `style=`, vérifié sous Chromium à chaque poussée.

## Le transport vers ce dont dépend le plan de contrôle

- **Vault** : un point d'accès `VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT` en HTTP simple arrête le démarrage
  sauf si Vault est sur cette machine (`config::vault_settings`) — le jeton et chaque secret scellé
  ou ouvert traverseraient le réseau en clair. C'est la règle de l'agent pour son plan de contrôle.
- **Base de données** : un certificat racine fourni (`VECTISPIRE_DB_SSL_ROOT_CERT`, ou celui de
  l'URL) implique `verify-identity` ; auparavant le mode par défaut l'ignorait et tout certificat
  était accepté. Un `VECTISPIRE_DB_SSL_MODE` explicite tient parole, et une connexion dont le
  certificat n'est pas vérifié est signalée à chaque démarrage sauf si la base est sur cette machine.
- **Navigateurs et agents** : Vectispire sert du HTTP simple et laisse TLS à un proxy. Le
  `docker-compose.yml` livré publie donc le port sur `127.0.0.1` (`VECTISPIRE_PUBLISH_ADDRESS`), où
  un proxy TLS de l'hôte le joint ; `0.0.0.0` est un choix que l'opérateur énonce.

## Risques résiduels, dits plutôt que sous-entendus

- **Points d'accès Docker/cluster propres à un agent distant** : `ReservedEndpoints` protège le démon,
  la base et l'API Kubernetes du plan de contrôle ; le `DOCKER_HOST` local d'un agent distant reste
  hors de sa vue, bien que le clonage n'invoque que `git`/`ssh` sur des schémas autorisés (`git://`
  étant refusé hors loopback).
- **`ENCRYPTION_KEY` locale vs HashiCorp Vault** : sous garde locale, une compromission de l'hôte du
  plan de contrôle expose `ENCRYPTION_KEY` ; `VECTISPIRE_ENCRYPTION_KMS_TYPE=vault` déporte le
  scellement dans Vault Transit.
- **Worker embarqué** : `VECTISPIRE_EMBEDDED_WORKER=true` maintient l'exécutant de conteneurs sur
  l'hôte du plan de contrôle ([0018](decisions/0018-the-docker-socket-is-never-mounted.md)) ; le
  passer à `false` avec des agents distants sur des hôtes séparés assure l'isolement complet.
