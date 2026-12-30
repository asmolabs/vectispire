"""How the Rust rewrite answers each OWASP ASVS 5.0.0 requirement of levels 1 and 2.

A rule's key is a chapter (``V10``), a section (``V6.5``) or a requirement (``V6.2.4``); the most
specific key that matches a requirement decides it. ``register.py --check`` fails when a level 1 or
2 requirement matches no rule, or a rule matches nothing — so a requirement added by a new ASVS
release, or a rule left behind by a typo, is seen rather than silently skipped.

Statuses:

- ``done``      — implemented; ``proof`` names the test that fails without it, or ``review`` when
                  only reading the code shows it.
- ``partial``   — part of the requirement holds; the text says which part does not.
- ``todo``      — not implemented yet, mostly because the Java module that carries it is not ported.
- ``deviation`` — deliberately not implemented, with the reason and what compensates.
- ``na``        — does not apply to what this application does today; the text says when it would.

Write the English and the French together: the two registers are generated from this file.
"""

SRV = "crates/vectispire-server"
STO = "crates/vectispire-storage"
DOM = "crates/vectispire-domain"
DPL = "crates/vectispire-domain-platform"
DFI = "crates/vectispire-domain-findings"
DAS = "crates/vectispire-domain-assessment"
DDE = "crates/vectispire-domain-delivery"
CON = "crates/vectispire-contracts"
CRY = "crates/vectispire-crypto"
KRN = "crates/vectispire-kernel"
UI = "crates/vectispire-ui"
AGT = "crates/vectispire-agent"
SCN = "crates/vectispire-scanning"
HTTP = f"{SRV}/tests/http.rs"
DB = f"{STO}/tests/database.rs"


def rule(status, en, fr, proof="review"):
    return {"status": status, "en": en, "fr": fr, "proof": proof}


RULES = {
    # ------------------------------------------------------------------ V1 Encoding and Sanitization
    "V1.1.1": rule("done",
        "JSON bodies and query strings are decoded once, by `serde` through axum's extractors, into typed structs before any check.",
        "Les corps JSON et les paramètres d'URL sont décodés une seule fois, par `serde` via les extracteurs axum, en structures typées avant tout contrôle."),
    "V1.1.2": rule("done",
        "Encoding is the last step and belongs to the renderer: `serde_json` for the API, Dioxus text nodes for the interface. Nothing is pre-escaped and stored.",
        "L'encodage est la dernière étape et appartient au moteur de rendu : `serde_json` pour l'API, les nœuds texte de Dioxus pour l'interface. Rien n'est pré-échappé puis stocké.",
        f"{UI}/tests/render.rs"),
    "V1.2.1": rule("done",
        "Dioxus escapes every interpolated text in HTML; the API answers JSON only, with its media type, but for its documents. In the four PDFs (`vectispire_server::pdf`) no text is PDF syntax: a string becomes the two-byte indices of its glyphs, written by pdf-writer, which escapes every string it writes; the documents carry no metadata.",
        "Dioxus échappe tout texte interpolé dans le HTML ; l'API ne répond que du JSON, avec son type de média, hormis ses documents. Dans les quatre PDF (`vectispire_server::pdf`), aucun texte n'est de la syntaxe PDF : une chaîne devient les indices sur deux octets de ses glyphes, écrits par pdf-writer, qui échappe toute chaîne qu'il écrit ; les documents ne portent aucune métadonnée.",
        f"{UI}/tests/render.rs, {SRV}/tests/regression_pdf.rs (the_face_draws_beyond_winansi)"),
    "V1.2.2": rule("done",
        "URLs built from data: the interface puts only integers in query strings (`api.rs`); the database URL percent-encodes its user, its password "
        "and its root certificate's path (`database_url.rs::encode`).",
        "URL construites à partir de données : l'interface ne place que des entiers dans les paramètres (`api.rs`) ; l'URL de base de données encode "
        "en pourcentage l'utilisateur, le mot de passe et le chemin du certificat racine (`database_url.rs::encode`).",
        f"{SRV}/src/config.rs (tests::jdbc_urls_and_secret_files), {SRV}/src/database_url.rs (tests::the_jdbc_tls_options_are_translated)"),
    "V1.2.3": rule("done",
        "JSON is produced by `serde_json` from typed structs; no JSON or JavaScript is assembled by string concatenation.",
        "Le JSON est produit par `serde_json` à partir de structures typées ; aucun JSON ni JavaScript n'est assemblé par concaténation.",
        f"{HTTP}"),
    "V1.2.4": rule("done",
        "SQL only in `vectispire-storage` — `deny.toml` bans `sqlx` from every other crate's graph — every value a bound parameter; no function takes a query string from its caller (the test-only `fixtures` module, compiled with the `db-tests` feature, is the one exception). Statement text is a `&'static str` or a `SqlText`, which only static fragments and integers compose (`storage::text`, sealed): a runtime string in SQL text does not compile, and `no_statement_text_leaves_the_type` names the few files allowed around the type. `Engine::sql` rewrites placeholders and quoting only.",
        "Le SQL n'existe que dans `vectispire-storage` — `deny.toml` bannit `sqlx` du graphe de toute autre crate — chaque valeur est un paramètre lié ; aucune fonction ne reçoit de requête de son appelant (seul le module de test `fixtures`, compilé avec la feature `db-tests`, fait exception). Le texte d'une requête est un `&'static str` ou un `SqlText`, que seuls des fragments statiques et des entiers composent (`storage::text`, scellé) : une chaîne d'exécution dans le texte SQL ne compile pas, et `no_statement_text_leaves_the_type` nomme les rares fichiers autorisés à contourner le type. `Engine::sql` ne réécrit que les paramètres et les guillemets.",
        f"{STO}/src/lib.rs (tests::no_statement_text_leaves_the_type), {DB} (users_sessions_and_settings)"),
    "V1.2.5": rule("done",
        "The control plane starts no process but through its built-in worker, which runs the agent's own executor in-process (`worker`, "
        "on with `VECTISPIRE_EMBEDDED_WORKER`). The agent — and that worker — starts two programs, `git` for the clone and `ssh-keygen` to read a deployment key before the network, each value one argument of a vector — the repository URL after `--`, the branch as `--branch=<name>` — never through a shell; every transport but HTTPS, SSH and `git://` is refused by git itself (`protocol.allow=never`). The one string git hands to a shell, `GIT_SSH_COMMAND`, holds this process's own paths alone, single-quoted. The scanners run as containers through the Docker Engine API, or as Kubernetes pods, their commands argument vectors.",
        "Le plan de contrôle ne lance aucun processus, sauf par son exécuteur intégré, qui fait tourner dans son processus l'exécuteur "
        "de l'agent lui-même (`worker`, actif avec `VECTISPIRE_EMBEDDED_WORKER`). L'agent — et cet exécuteur — lance deux programmes, `git` pour le clonage et `ssh-keygen` pour lire une clé de déploiement avant le réseau, chaque valeur un argument d'un vecteur — l'URL du dépôt après `--`, la branche en `--branch=<nom>` — jamais via un shell ; tout transport autre que HTTPS, SSH et `git://` est refusé par git lui-même (`protocol.allow=never`). La seule chaîne que git confie à un shell, `GIT_SSH_COMMAND`, ne contient que les chemins propres au processus, entre apostrophes. Les scanners tournent en conteneurs via l'API Docker Engine, ou en pods Kubernetes, leurs commandes des vecteurs d'arguments.",
        f"{SCN}/src/clone.rs (tests::a_path_is_quoted_for_the_shell_git_hands_it_to, tests::a_url_and_a_token_are_refused_before_the_network), {SCN}/tests/docker.rs (a_clone_that_fails_reports_its_kind_and_scans_nothing, a_deployment_key_that_does_not_parse_is_refused_before_the_network)"),
    "V1.2.6": rule("na", "No LDAP.", "Pas de LDAP."),
    "V1.2.7": rule("na", "No XPath.", "Pas de XPath."),
    "V1.2.8": rule("na", "No LaTeX processor.", "Pas de processeur LaTeX."),
    "V1.2.9": rule("done",
        "No regular expression is built from input. The patterns that read repository content in the agent — the API discovery, the manifest reader — are literals compiled once, and the `regex` crate matches in time linear in the text whatever the pattern: no committed file can make one backtrack (Java needed a budget of reads per character for that).",
        "Aucune expression régulière n'est construite à partir d'une entrée. Les motifs qui lisent le contenu des dépôts dans l'agent — la découverte d'API, la lecture du manifeste — sont des littéraux compilés une fois, et la crate `regex` reconnaît en temps linéaire dans le texte quel que soit le motif : aucun fichier versionné ne peut en faire revenir un en arrière (Java avait besoin d'un budget de lectures par caractère pour cela).",
        f"{SCN}/tests/scanners_regression.rs (the_api_inventory_is_discovered_as_the_jvm_discovers_it)"),
    "V1.3.1": rule("na", "No rich-text input.", "Aucune saisie de texte riche."),
    "V1.3.2": rule("done",
        "No dynamic code execution: Rust has no `eval`, and the content security policy refuses `'unsafe-eval'` — `'wasm-unsafe-eval'` allows compiling the interface's WebAssembly and nothing else.",
        "Aucune exécution dynamique de code : Rust n'a pas d'`eval`, et la politique de sécurité du contenu refuse `'unsafe-eval'` — `'wasm-unsafe-eval'` autorise la compilation du WebAssembly de l'interface et rien d'autre.",
        f"{SRV}/src/http/headers.rs (tests::the_policy_carries_what_asvs_asks_and_no_eval)"),
    "V1.3.3": rule("na", "No input reaches a dangerous context (shell, interpreter, template) today.", "Aucune entrée n'atteint un contexte dangereux (shell, interpréteur, gabarit) aujourd'hui."),
    "V1.3.4": rule("na", "No user-supplied SVG.", "Aucun SVG fourni par un utilisateur."),
    "V1.3.5": rule("done",
        "The one Markdown rendered is the OWASP report a model writes from findings other people wrote: the server parses it once into blocks of plain text (`owasp::markdown`, Java's `OwaspMarkdown`, proven against the JVM), and the screen places each block's text into an element it chose — nothing is interpreted, no `dangerous_inner_html`. No CSS or XSL from anybody is rendered.",
        "Le seul Markdown rendu est le rapport OWASP qu'un modèle rédige à partir de constats écrits par d'autres : le serveur l'analyse une fois en blocs de texte brut (`owasp::markdown`, `OwaspMarkdown` de Java, prouvé contre la JVM), et l'écran place le texte de chaque bloc dans un élément qu'il a choisi — rien n'est interprété, aucun `dangerous_inner_html`. Aucun CSS ni XSL de qui que ce soit n'est rendu.",
        f"{DOM}/tests/regression_owasp.rs (the_reports_blocks_are_the_jvms), {UI}/tests/render_owasp.rs (a_report_is_placed_as_text_and_its_markup_never_interpreted, a_models_advice_is_said_to_be_one_and_never_rendered_as_markup)"),
    "V1.3.6": rule("done",
        "Every outbound HTTP call of the control plane goes through one door. The guard (`vectispire_domain::outbound`, Java's `OutboundUrlGuard` and "
        "`ReservedEndpoints`, proven against the JVM): only `http`/`https`, every address a name resolves to checked on its bytes — link-local and cloud metadata "
        "addresses (in every IPv6 wrapping), the unspecified address, and per use private or public addresses refused — and Vectispire's own endpoints (the Docker "
        "daemon, the database's hosts and X protocol port, the cluster's API service, ports 6443 and 10250 on every host) refused under every policy, loopback counting "
        "as one machine; its reserved endpoints read at start-up, an unreadable one stopping it. The sender (`pinned`: `OutboundPost`, `OutboundHttp`, `OutboundJson`, "
        "`OutboundDownload`) asks the guard again at every send, connects only to the addresses it checked (a resolver per request that knows the checked name and "
        "refuses every other; an address literal held against the guard's reading of the host), follows no redirect (the EPSS download alone follows one, same-origin, "
        "the guard asked again), uses no proxy, retries nothing, reads at most 4 MiB and abandons an exchange past twice its timeout. Through it go the notification "
        "channels (webhook, Slack, Teams, Discord, the per-team webhooks), the trackers, the forge connections — their discoveries and their change-review "
        "readings — (a next page held to the connection's origin and API root), the SIEM webhook (syslog asks the same guard and connects to the checked address), the model endpoints, the threat feeds and the identity provider's "
        "discovery, keys, token and user-info endpoints. The repository host list and the agent claim ask the same guard before every repository task; the agent's clone "
        "checks the URL again and refuses a link-local or metadata address on its own network. The one destination outside it is the mail relay, the operator's "
        "configuration read at start like the database's address, never a value a user can point anywhere.",
        "Tout appel HTTP sortant du plan de contrôle passe par une seule porte. La garde (`vectispire_domain::outbound`, `OutboundUrlGuard` et `ReservedEndpoints` de "
        "Java, prouvés contre la JVM) : seuls `http`/`https`, chaque adresse qu'un nom résout vérifiée sur ses octets — adresses link-local et de métadonnées cloud (sous"
        " toutes les formes IPv6), adresse non spécifiée, et selon l'usage adresses privées ou publiques refusées — et les points d'accès de Vectispire lui-même (le "
        "démon Docker, les hôtes de la base et son port X protocol, le service d'API du cluster, les ports 6443 et 10250 de tout hôte) refusés quelle que soit la "
        "politique, le loopback comptant comme une seule machine ; ses points réservés lus au démarrage, un illisible l'arrêtant. L'émetteur (`pinned` : `OutboundPost`, "
        "`OutboundHttp`, `OutboundJson`, `OutboundDownload`) redemande la garde à chaque envoi, ne se connecte qu'aux adresses vérifiées (un résolveur par requête qui "
        "connaît le nom vérifié et refuse tout autre ; une adresse littérale confrontée à la lecture de l'hôte par la garde), ne suit aucune redirection (seul le "
        "téléchargement EPSS en suit une, de même origine, la garde redemandée), n'utilise aucun proxy, ne réessaie rien, lit au plus 4 Mio et abandonne un échange au "
        "double de son délai. Y passent les canaux de notification (webhook, Slack, Teams, Discord, les webhooks d'équipe), les gestionnaires de tickets, les connexions "
        "aux forges — leurs découvertes et leurs lectures de revues de changements — (une page suivante tenue à l'origine et à la racine "
        "d'API de la connexion), le webhook SIEM (syslog demande la même garde et se connecte à l'adresse "
        "vérifiée), les points d'accès des modèles, les flux de menaces et les points d'accès de découverte, de clés, de jeton et d'informations utilisateur du "
        "fournisseur d'identité. La liste des hôtes de dépôts et la réclamation de l'agent demandent la même garde avant chaque tâche de dépôt ; le clonage de l'agent "
        "revérifie l'URL et refuse une adresse link-local ou de métadonnées sur son propre réseau. La seule destination hors de cette porte est le relais de courriel, "
        "configuration de l'opérateur lue au démarrage comme l'adresse de la base, jamais une valeur qu'un utilisateur peut diriger ailleurs.",
        f"{DPL}/src/outbound/tests.rs (refuses_link_local_every_spelling, refuses_metadata_outside_link_local, refuses_the_unspecified_address, loopback_is_one_machine_for_a_reservation, refuses_the_daemon_and_the_database, reserves_the_api_server_behind_the_service, a_clone_is_refused_the_reserved_endpoints), {DOM}/tests/regression.rs (destinations_are_refused_as_the_jvm_refuses_them, reserved_endpoints_are_read_as_the_jvm_reads_them), {SRV}/src/config.rs (an_unreadable_address_stops_the_start), {SRV}/tests/outbound_send.rs (a_name_that_resolves_nowhere_still_reaches_the_checked_address, a_redirect_is_not_followed, a_host_that_was_not_checked_is_refused, the_destination_is_checked_again_at_every_send, an_answer_past_the_ceiling_fails_the_call_without_being_read_further, an_answer_trickled_inside_the_read_timeout_is_abandoned_at_the_deadline, a_reserved_endpoint_is_refused), {SRV}/tests/forges.rs (each_refusal_is_on_the_guard_it_names_and_two_are_recorded, a_next_page_elsewhere_is_never_followed_and_is_recorded), "
        f"{SRV}/tests/change_reviews.rs (a_next_page_elsewhere_is_refused_before_it_is_sent), {DDE}/src/forges/listing.rs (a_page_elsewhere_is_refused_before_anything_is_sent), {DOM}/tests/regression_tickets.rs (a_reference_becomes_the_segment_the_jvm_makes_of_it, a_github_project_is_held_to_owner_and_repository_as_the_jvm_holds_it), {SRV}/tests/exploration.rs (the_feeds_are_synchronised_through_the_guard_and_audited_once_each), {SRV}/tests/notifications.rs (unsigned_is_a_valid_configuration_and_a_private_address_needs_the_operators_word), {SRV}/tests/siem_send.rs (vectispires_own_endpoints_are_refused_whatever_the_policy, a_webhook_on_loopback_is_refused_under_the_public_policy), {SRV}/tests/owasp.rs (a_model_that_fails_or_an_endpoint_the_guard_refuses_leaves_a_failed_report), {SRV}/tests/single_sign_on.rs (the_provider_is_held_to_its_issuer_and_to_the_guard)"),
    "V1.3.7": rule("na", "No server-side template is built from input.", "Aucun gabarit serveur n'est construit à partir d'une entrée."),
    "V1.3.8": rule("na", "No JNDI (a Java mechanism).", "Pas de JNDI (mécanisme Java)."),
    "V1.3.9": rule("na", "No memcache.", "Pas de memcache."),
    "V1.3.10": rule("done",
        "Format strings are compile-time (`format!`); the interface's `{{name}}` substitution (`i18n::fill`) inserts values into the application's own templates and never re-reads them.",
        "Les chaînes de format sont figées à la compilation (`format!`) ; la substitution `{{nom}}` de l'interface (`i18n::fill`) insère des valeurs dans les gabarits de l'application et ne les relit jamais.",
        f"{UI}/src/i18n/problems.rs (problems_read_in_french_by_code_and_in_english_by_detail)"),
    "V1.3.11": rule("done",
        "Every mail is plain text from the application's own templates; its subject is written on one line — every control character, CR and LF included, a space (`MailContent::one_line_subject`) — every address is parsed as one before anything is connected to, and the message is built by lettre, which encodes its headers and dot-stuffs its body. No SMTP command or header is assembled from data.",
        "Chaque courriel est du texte brut issu des gabarits de l'application ; son objet est écrit sur une ligne — chaque caractère de contrôle, CR et LF compris, devient une espace (`MailContent::one_line_subject`) —, chaque adresse est lue comme telle avant toute connexion, et le message est construit par lettre, qui encode ses en-têtes et protège les points de son corps. Aucune commande SMTP ni aucun en-tête n'est assemblé à partir de données.",
        f"{SRV}/tests/mail_send.rs (a_message_goes_over_starttls_verified_against_the_pinned_ca_and_authenticated, a_refusal_a_silence_and_an_address_that_is_none_are_failures)"),
    "V1.4.1": rule("done",
        "Rust, with `unsafe_code = \"forbid\"` in every crate of the workspace.",
        "Rust, avec `unsafe_code = \"forbid\"` dans chaque crate de l'espace de travail.",
        "Cargo.toml ([workspace.lints.rust])"),
    "V1.4.2": rule("done",
        "`overflow-checks = true` in the release profile; conversions between integer types go through `try_from`, never `as`, where a value comes from outside.",
        "`overflow-checks = true` dans le profil de release ; les conversions entre entiers passent par `try_from`, jamais `as`, quand la valeur vient de l'extérieur.",
        "Cargo.toml ([profile.release])"),
    "V1.4.3": rule("done", "Ownership frees memory; no raw pointer exists (no `unsafe`).", "La possession libère la mémoire ; aucun pointeur brut n'existe (pas d'`unsafe`)."),
    "V1.5.1": rule("done",
        "Every XML Vectispire reads — the coverage and test reports, the checklist workbooks (an XLSX is XML), a report plugin's output, the `pom.xml` the agent reads — goes through `imports::safe_xml`, on `quick-xml`, which has no DTD support: "
        "no entity is defined and no DTD loaded or fetched; a DOCTYPE with an internal subset (external entities, a billion laughs) is refused outright, an undeclared entity is refused in text, "
        "and nesting, attributes and the element count are bounded.",
        "Tout XML que lit Vectispire — les rapports de couverture et de tests, les classeurs de checklists (un XLSX est du XML), la sortie d'un greffon de rapport, "
        "le `pom.xml` que lit l'agent — passe par `imports::safe_xml`, sur `quick-xml`, "
        "qui ne gère aucune DTD : aucune entité n'est définie, aucune DTD chargée ni récupérée ; un DOCTYPE à sous-ensemble interne (entités externes, « billion laughs ») est refusé d'emblée, "
        "une entité non déclarée est refusée dans le texte, et l'imbrication, les attributs et le nombre d'éléments sont bornés.",
        f"{DFI}/src/imports/safe_xml.rs (tests::a_named_dtd_is_tolerated_and_an_internal_subset_refused, "
        "tests::an_undeclared_entity_is_refused_in_text_and_reads_as_nothing_in_an_attribute_under_a_named_dtd, tests::the_bounds)"),
    "V1.5.2": rule("done",
        "Deserialization is `serde` into concrete structs; no polymorphic type is chosen by the input, and unknown enum values are refused.",
        "La désérialisation se fait par `serde` vers des structures concrètes ; aucun type polymorphe n'est choisi par l'entrée, et les valeurs d'énumération inconnues sont refusées.",
        f"{KRN}/src/wire.rs"),

    # ------------------------------------------------------- V2 Validation and Business Logic
    "V2.1.1": rule("done",
        "This register's annex \"Input validation rules\" states where input becomes a type (`Body`, `Params`, `RawBody`, then a `TryFrom` or a `parse`), "
        "the common rules (text stripped and bounded, refused rather than cut; enumerations exact; `ListWindow`; dates; outbound addresses) and each kind of "
        "data with its format, length, enumeration or range and the type that enforces it; imported documents in \"Uploads and imports\". "
        "`register.py --check` fails when a limit the annex cites (`domain/team.rs:MAX_NAME_LENGTH = 100`) is gone from the code or holds another value.",
        "L'annexe « Règles de validation des entrées » de ce registre dit où une entrée devient un type (`Body`, `Params`, `RawBody`, puis un `TryFrom` ou "
        "un `parse`), les règles communes (texte épuré et borné, refusé plutôt que coupé ; énumérations exactes ; `ListWindow` ; dates ; adresses sortantes) "
        "et chaque sorte de donnée avec son format, sa longueur, son énumération ou son intervalle et le type qui l'impose ; les documents importés dans "
        "« Téléversements et imports ». `register.py --check` échoue quand une limite que cite l'annexe (`domain/team.rs:MAX_NAME_LENGTH = 100`) a quitté "
        "le code ou y vaut autre chose.",
        "security/asvs/register.py"),
    "V2.1.2": rule("done",
        "This register's annex \"Combined and contextual rules\" lists what one field cannot say alone, each checked in the domain before anything is written: "
        "`limit`/`offset`, date ranges, one target of two, triage status against justification and review date, four-eyes, a credential against its URL and "
        "host, a key's restriction, a SARIF source's scope and tools, the SIEM protocol against its endpoint, header and CA, the statement of applicability, "
        "the accounts that keep an administrator, the losses a rule set's activation must name, a checklist's edition, a standing triage rule's terms and its approval.",
        "L'annexe « Règles combinées et contextuelles » de ce registre liste ce qu'un champ ne peut pas dire seul, chaque règle vérifiée dans le domaine avant "
        "toute écriture : `limit`/`offset`, intervalles de dates, une cible sur deux, statut de triage face à la justification et à la date de revue, double "
        "validation, un identifiant face à son URL et à son hôte, la restriction d'une clé, la portée et les outils d'une source SARIF, le protocole SIEM face "
        "à son point d'accès, son en-tête et son AC, la déclaration d'applicabilité, les comptes qui gardent un administrateur, les pertes que doit nommer "
        "l'activation d'un jeu de règles, l'édition d'une checklist, les termes d'une règle de triage permanente et son approbation.",
        f"{DAS}/src/triage_rules/tests.rs, {SRV}/tests/triage_rules.rs (four_eyes_on_approval_and_a_hidden_scope_answer_as_java_does), "
        f"{SRV}/tests/four_eyes.rs (a_champion_held_to_developers_requests_approves_nobody_else_s)"),
    "V2.1.3": rule("done",
        "The limits are documented in this register's annex, \"Limits and anti-automation\".",
        "Les limites sont documentées dans l'annexe de ce registre, « Limites et anti-automatisation »."),
    "V2.2.1": rule("done",
        "Positive validation: sign-in names against an allowlist grammar, enumerations by exact wire name, pages by `ListWindow`; a refusal is a 400 problem naming the rule.",
        "Validation positive : noms de connexion contre une grammaire en liste blanche, énumérations par leur nom exact, pages par `ListWindow` ; un refus est un problème 400 qui nomme la règle.",
        f"{HTTP} (a_role_marker_is_not_authorization)"),
    "V2.2.2": rule("done",
        "Every check runs on the server; the interface's `minlength` and `required` are conveniences only.",
        "Chaque contrôle s'exécute sur le serveur ; `minlength` et `required` de l'interface ne sont que des commodités.",
        f"{HTTP} (sign_in_then_the_password_change_gate)"),
    "V2.2.3": rule("done", "`ListWindow` refuses an offset that is not a multiple of the limit, and an offset without a limit.", "`ListWindow` refuse un décalage qui n'est pas un multiple de la limite, et un décalage sans limite.", f"{DPL}/src/paging.rs (refuses_what_is_not_a_page)"),
    "V2.3.1": rule("done",
        "An account that owes a password change reaches `me`, sign-out and the change only (`OwnAccount`); every other route answers 403 `password-change-required`. "
        "A finding leaves the backlog only through its steps — triage by a person, or a scan that no longer sees it: a waiver written in the scanned source "
        "(`# nosemgrep`, `gitleaks:allow`, `#checkov:skip=`) is reported with its mark instead of obeyed, so a commit cannot skip triage and resolve the issue.",
        "Un compte qui doit changer son mot de passe n'atteint que `me`, la déconnexion et le changement (`OwnAccount`) ; toute autre route répond 403 `password-change-required`. "
        "Un constat ne quitte le backlog que par ses étapes — le triage par une personne, ou une analyse qui ne le voit plus : une levée écrite dans la source analysée "
        "(`# nosemgrep`, `gitleaks:allow`, `#checkov:skip=`) est rapportée avec sa marque au lieu d'être obéie, si bien qu'un commit ne peut sauter le triage et résoudre le problème.",
        f"{HTTP} (sign_in_then_the_password_change_gate), {SCN}/tests/suppressions.rs, {SCN}/tests/docker.rs (an_in_line_suppression_is_reported_marked_by_every_scanner), "
        f"{SRV}/tests/source_suppressions.rs (a_finding_waived_in_source_keeps_its_issue_open_and_the_waiver_is_shown)"),
    "V2.3.2": rule("done", "The documented sign-in limits are what `throttle.rs` enforces.", "Les limites de connexion documentées sont celles qu'applique `throttle.rs`.", f"{HTTP} (failures_are_uniform_throttled_and_audited)"),
    "V2.3.3": rule("done",
        "Multi-step writes are one transaction: a password change with its session closures and key revocations, the first account with its setting, a gate policy version with the one it supersedes, an audit entry with its lock, a migration with its history row.",
        "Les écritures en plusieurs étapes forment une transaction : un changement de mot de passe avec ses fermetures de sessions et révocations de clés, le premier compte avec son réglage, une version de politique de gate avec celle qu'elle remplace, une entrée d'audit avec son verrou, une migration avec sa ligne d'historique.",
        f"{DB} (gate_policies_version_and_the_backlog_reads_as_the_gate_reads_it)"),
    "V2.3.4": rule("done",
        "Contended resources are locked: the audit chain's head row, the first account's creation, the migration lock.",
        "Les ressources disputées sont verrouillées : la ligne de tête de la chaîne d'audit, la création du premier compte, le verrou de migration.",
        f"{DB} (the_audit_chain_holds_under_concurrent_writers)"),
    "V2.4.1": rule("partial",
        "In place: the sign-in doors bucketed per address (Java's `LoginRateLimitFilter`, ten a minute, before any lookup) and the password throttle's ceilings, "
        "counted in `t_login_attempt` by every instance (V6.3.1); refused bearer credentials capped (Java's `BearerRateLimitFilter`: 60 refusals in 5 minutes per "
        "address, then 429 for every credentialed request from it, the emptying audited and signalled); every integration API key held to "
        "`VECTISPIRE_API_KEY_REQUESTS_PER_MINUTE` requests a minute (600 unless set, `KeyBudget`, 429); the anonymous tracker webhook held to `VECTISPIRE_WEBHOOK_REQUESTS_PER_WINDOW` deliveries per `VECTISPIRE_WEBHOOK_REQUEST_WINDOW` "
        "(300 a minute unless set, bounded at start) per address before any secret is read; four Argon2 derivations at a time; a body ceiling on every route and a page ceiling on every list. "
        "Every per-address ceiling counts the client the trusted proxies resolve (V15.3.4). "
        "The webhook's ceiling is counted by every instance together in `t_rate_window` too, as Java counts it, so the configured figure is the deployment's. "
        "Still partial, for two gaps: a signed-in session's own requests are not counted (as in Java), so a person may ask for the costly documents "
        "(PDFs, exports, evidence bundles) as fast as they like — nothing bounds one session's share of the server; and the doors' bucket, the bearer ceiling "
        "and a key's budget are per process (as Java's are), so N instances admit N times the figure.",
        "En place : les portes de connexion limitées par adresse (`LoginRateLimitFilter` de Java, dix par minute, avant toute recherche) et les plafonds du "
        "throttle des mots de passe, comptés dans `t_login_attempt` par toutes les instances (V6.3.1) ; les identifiants porteurs refusés plafonnés "
        "(`BearerRateLimitFilter` de Java : 60 refus en 5 minutes par adresse, puis 429 pour toute requête munie d'un identifiant depuis celle-ci, l'épuisement "
        "audité et signalé) ; chaque clé d'API d'intégration tenue à `VECTISPIRE_API_KEY_REQUESTS_PER_MINUTE` requêtes par minute (600 par défaut, `KeyBudget`, "
        "429) ; le webhook anonyme des trackers tenu à `VECTISPIRE_WEBHOOK_REQUESTS_PER_WINDOW` livraisons par `VECTISPIRE_WEBHOOK_REQUEST_WINDOW` (300 par minute par défaut, bornes vérifiées au démarrage) et par adresse avant toute lecture de secret ; quatre dérivations Argon2 à la fois ; "
        "un plafond de corps sur chaque route et de page sur chaque liste. Chaque plafond par adresse compte le client que résolvent les proxys de confiance (V15.3.4). "
        "Le plafond du webhook est aussi compté par toutes les instances ensemble dans `t_rate_window`, comme Java le compte : le chiffre réglé est celui du déploiement. "
        "Encore partiel, pour deux manques : les requêtes d'une session connectée ne sont pas comptées (comme en Java), une personne peut donc demander les "
        "documents coûteux (PDF, exports, lots de preuves) aussi vite qu'elle veut — rien ne borne la part du serveur qu'une session prend ; et le seau des "
        "portes, le plafond des porteurs et le budget d'une clé sont par processus (comme ceux de Java) : N instances admettent N fois le chiffre.",
        f"{SRV}/tests/deployment_controls.rs (an_api_key_is_held_to_the_configured_budget, two_instances_count_the_same_failures), {SRV}/tests/inbound.rs (the_ceiling_is_the_deployments_not_each_instances), {DB} (two_instances_hitting_one_window_share_its_count)"),
    # ------------------------------------------------------------------ V3 Web Frontend Security
    "V3.2.1": rule("done",
        "Every response carries its `Content-Type`, `X-Content-Type-Options: nosniff` and the content security policy; API errors are `application/problem+json`.",
        "Chaque réponse porte son `Content-Type`, `X-Content-Type-Options: nosniff` et la politique de sécurité du contenu ; les erreurs de l'API sont en `application/problem+json`.",
        f"{HTTP} (every_route_refuses_the_anonymous_unless_listed)"),
    "V3.2.2": rule("done",
        "Text from the API is rendered as text nodes by Dioxus, and attribute values escaped; `dangerous_inner_html` is used nowhere in the interface, nor an inline `style:` attribute, which a test reads the sources for. "
        "A link from the API is followed only when it is `http:` or `https:` (`pages::words::safe_href`), and the server refuses any other ticket URL.",
        "Le texte venu de l'API est rendu en nœuds texte par Dioxus, et les valeurs d'attribut échappées ; `dangerous_inner_html` n'est utilisé nulle part dans l'interface, pas plus qu'un attribut `style:` en ligne, "
        "ce qu'un test vérifie dans les sources. Un lien venu de l'API n'est suivi que s'il est en `http:` ou `https:` (`pages::words::safe_href`), et le serveur refuse toute autre URL de ticket.",
        f"{UI}/tests/render_integrations.rs (api_text_is_rendered_as_text_and_no_component_injects_markup, a_ticket_url_becomes_a_link_only_when_it_is_a_web_address), "
        f"{UI}/src/pages/words.rs (tests::only_web_links_are_followed), {DDE}/src/tickets/links.rs (tests::a_ticket_url_is_a_web_address_and_nothing_a_click_would_run)"),
    "V3.3.1": rule("deviation",
        "The session is a bearer token in the interface's memory; the only cookies are single sign-on's — `zs_sso`, binding an authorization request to its browser, and `zs_handoff`, the one-minute hand-off. Both are `Secure`: with a provider, `VECTISPIRE_PUBLIC_URL` is required and `https://` — plain HTTP only on this machine (`PublicOrigin`) —, and neither carries a `__Host-`/`__Secure-` prefix: a browser refuses such a cookie over plain HTTP, and an internal plain-HTTP origin must stay reachable (the same reason there is no HSTS). The names are Java's, which an upgraded installation's browsers may still hold.",
        "La session est un jeton porteur en mémoire de l'interface ; les seuls cookies sont ceux de l'authentification unique — `zs_sso`, qui lie une demande d'autorisation à son navigateur, et `zs_handoff`, le passage de relais d'une minute. Tous deux sont `Secure` : avec un fournisseur, `VECTISPIRE_PUBLIC_URL` est exigée et en `https://` — HTTP en clair sur cette machine seulement (`PublicOrigin`) —, et aucun ne porte de préfixe `__Host-`/`__Secure-` : un navigateur refuse un tel cookie en HTTP clair, et une origine interne en HTTP clair doit rester joignable (la raison même de l'absence de HSTS). Les noms sont ceux de Java, qu'un navigateur d'une installation mise à niveau peut encore détenir.",
        f"{SRV}/tests/single_sign_on.rs (a_prepared_account_signs_on_and_trades_its_handoff_once, a_public_client_on_a_developers_machine), "
        f"{SRV}/src/services/single_sign_on.rs (tests::the_public_origin_is_https_or_this_machine), "
        f"{SRV}/src/config.rs (tests::single_sign_on_needs_its_public_origin_and_trusts_usernames_only_when_told)"),
    "V3.3.2": rule("done",
        "Both single sign-on cookies are `SameSite=Lax`: the browser comes back from the provider's origin by a top-level navigation, which `Strict` would strip; a cross-site POST — the hand-off's exchange — never carries them. `zs_sso` is sent to the callback's path alone.",
        "Les deux cookies de l'authentification unique sont `SameSite=Lax` : le navigateur revient de l'origine du fournisseur par une navigation de premier niveau, que `Strict` dépouillerait ; un POST intersite — l'échange du relais — ne les porte jamais. `zs_sso` n'est envoyé qu'au chemin du rappel.",
        f"{SRV}/tests/single_sign_on.rs (a_prepared_account_signs_on_and_trades_its_handoff_once)"),
    "V3.3.3": rule("deviation",
        "No `__Host-` prefix, for the reason of V3.3.1; both cookies are host-only (no `Domain`) all the same.",
        "Aucun préfixe `__Host-`, pour la raison de V3.3.1 ; les deux cookies sont tout de même limités à l'hôte (aucun `Domain`)."),
    "V3.3.4": rule("done",
        "Both cookies are `HttpOnly`; the hand-off's token reaches the browser only through `Set-Cookie`, and the page trades it without reading it. The session it is exchanged for is the interface's bearer token, by design held in memory.",
        "Les deux cookies sont `HttpOnly` ; le jeton du relais n'atteint le navigateur que par `Set-Cookie`, et la page l'échange sans le lire. La session obtenue en échange est le jeton porteur de l'interface, gardé en mémoire par conception.",
        f"{SRV}/tests/single_sign_on.rs (a_prepared_account_signs_on_and_trades_its_handoff_once)"),
    "V3.4.1": rule("deviation",
        "No `Strict-Transport-Security`, as in the Java control plane: Vectispire is routinely reached over plain HTTP on an internal address, and HSTS seen once makes that origin unreachable. Compensation: a public deployment sits behind the TLS-terminating proxy, which sets HSTS (one year, subdomains) — the deployment guide must say so.",
        "Pas de `Strict-Transport-Security`, comme pour le plan de contrôle Java : Vectispire est souvent servi en HTTP sur une adresse interne, et un HSTS vu une fois rend cette origine injoignable. Compensation : un déploiement public passe par le proxy TLS, qui pose HSTS (un an, sous-domaines) — le guide de déploiement doit le dire.",
        f"{SRV}/src/http/headers.rs"),
    "V3.4.2": rule("done",
        "No CORS header is ever sent: the interface and the API share one origin, so a cross-origin read is refused by the browser.",
        "Aucun en-tête CORS n'est jamais envoyé : l'interface et l'API partagent une origine, une lecture d'une autre origine est donc refusée par le navigateur."),
    "V3.4.3": rule("done",
        "A global policy on every response: `default-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`, no `'unsafe-eval'`, no inline script, and — stricter than Java's `'unsafe-inline'` — no inline style: `style-src 'self'`. The browser build's `index.html` loads its module with an external `<script type=\"module\" src=…>` and its one stylesheet with a `<link>` (`vectispire-ui/public/vectispire.css`), and no component sets a `style` attribute — Dioxus' interpreter writes one only for such an attribute, the theme is a `data-theme` attribute the stylesheet reads. Served by the control plane under this policy, the interface was driven in Chromium through the sign-in, the dashboard, the backlog, an issue, the administration screens, a refused form and a dialog, light and dark, desktop and phone, with no CSP refusal and no console error (08/12/2026); the `browser` job of `.github/workflows/rust.yml` fails on a build whose page carries an inline script or style.",
        "Une politique globale sur chaque réponse : `default-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`, pas d'`'unsafe-eval'`, pas de script en ligne et — plus strict que le `'unsafe-inline'` de Java — pas de style en ligne : `style-src 'self'`. L'`index.html` du build navigateur charge son module par un `<script type=\"module\" src=…>` externe et son unique feuille de style par un `<link>` (`vectispire-ui/public/vectispire.css`), et aucun composant ne pose d'attribut `style` — l'interpréteur de Dioxus n'en écrit que pour un tel attribut, le thème est un attribut `data-theme` que la feuille lit. Servie par le plan de contrôle sous cette politique, l'interface a été parcourue dans Chromium — connexion, tableau de bord, backlog, un constat, les écrans d'administration, un formulaire refusé et une boîte de dialogue, clair et sombre, bureau et téléphone — sans refus CSP ni erreur de console (08/12/2026) ; le job `browser` de `.github/workflows/rust.yml` échoue sur un build dont la page porte un script ou un style en ligne.",
        f"{SRV}/src/http/headers.rs (tests::the_policy_carries_what_asvs_asks_and_no_eval)"),
    "V3.4.4": rule("done", "`X-Content-Type-Options: nosniff` on every response.", "`X-Content-Type-Options: nosniff` sur chaque réponse.", f"{SRV}/src/http/headers.rs"),
    "V3.4.5": rule("done", "`Referrer-Policy: no-referrer` on every response.", "`Referrer-Policy: no-referrer` sur chaque réponse.", f"{SRV}/src/http/headers.rs"),
    "V3.4.6": rule("done", "`frame-ancestors 'none'` on every response (and `X-Frame-Options: DENY` for older browsers).", "`frame-ancestors 'none'` sur chaque réponse (et `X-Frame-Options: DENY` pour les navigateurs anciens).", f"{SRV}/src/http/headers.rs (the_policy_carries_what_asvs_asks_and_no_eval)"),
    "V3.5.1": rule("done",
        "Requests are authenticated by an `Authorization: Bearer` header, which is not CORS-safelisted: a browser does not attach it to a cross-site request, so no forged request carries a credential.",
        "Les requêtes sont authentifiées par un en-tête `Authorization: Bearer`, qui n'est pas « CORS-safelisted » : un navigateur ne le joint pas à une requête intersite, aucune requête forgée ne porte donc d'identifiant.",
        f"{HTTP}"),
    "V3.5.2": rule("done", "No CORS preflight is answered: there is no CORS configuration at all.", "Aucun pré-vol CORS n'est accepté : il n'y a aucune configuration CORS."),
    "V3.5.3": rule("done", "Every state change is a POST, a PUT or a DELETE; GET routes only read.", "Tout changement d'état est un POST, un PUT ou un DELETE ; les routes GET ne font que lire.", f"{SRV}/src/routes.rs"),
    "V3.5.4": rule("na", "One application on one origin.", "Une seule application sur une seule origine."),
    "V3.5.5": rule("na", "No `postMessage` listener.", "Aucun écouteur `postMessage`."),
    "V3.7.1": rule("done", "WebAssembly and current browser APIs; no plugin technology.", "WebAssembly et API de navigateur actuelles ; aucune technologie de greffon."),
    "V3.7.2": rule("na", "The application redirects to no other host.", "L'application ne redirige vers aucun autre hôte."),

    # ------------------------------------------------------------------ V4 API and Web Service
    "V4.1.1": rule("done",
        "Every body has its media type: `application/json` (UTF-8 by RFC 8259, which defines no charset parameter), `application/problem+json`, and the interface's files typed by `tower-http`.",
        "Chaque corps a son type de média : `application/json` (UTF-8 par la RFC 8259, qui ne définit pas de paramètre charset), `application/problem+json`, et les fichiers de l'interface typés par `tower-http`.",
        f"{HTTP}"),
    "V4.1.2": rule("na", "The redirect from HTTP to HTTPS is the TLS proxy's; the API never redirects.", "La redirection de HTTP vers HTTPS est celle du proxy TLS ; l'API ne redirige jamais."),
    "V4.1.3": rule("done",
        "`X-Forwarded-For` is believed only from a peer `VECTISPIRE_TRUSTED_PROXIES` names, as Java's `TrustedProxies` does: empty — the default — trusts nobody "
        "and the peer is the client; no other header an intermediary sets is read. `X-Forwarded-Proto` decides nothing: a cookie is `Secure` by "
        "`VECTISPIRE_PUBLIC_URL`. See V15.3.4.",
        "`X-Forwarded-For` n'est cru que d'un pair que nomme `VECTISPIRE_TRUSTED_PROXIES`, comme le fait `TrustedProxies` en Java : vide — le défaut — ne fait "
        "confiance à personne et le pair est le client ; aucun autre en-tête posé par un intermédiaire n'est lu. `X-Forwarded-Proto` ne décide de rien : un cookie "
        "est `Secure` d'après `VECTISPIRE_PUBLIC_URL`. Voir V15.3.4.",
        f"{SRV}/tests/deployment_controls.rs (without_a_trusted_proxy_the_header_chooses_nothing)"),
    "V4.2.1": rule("partial",
        "No component of this application parses HTTP itself: framing is hyper's alone. Whether the proxy in front frames requests the same way is the deployment's, and is not checked here.",
        "Aucun composant de l'application n'analyse HTTP lui-même : le découpage est celui de hyper seul. Que le proxy placé devant découpe les requêtes de la même façon relève du déploiement, et n'est pas vérifié ici."),
    "V4.3": rule("na", "No GraphQL.", "Pas de GraphQL."),
    "V4.4": rule("done",
        "Nothing accepts a WebSocket: the agent protocol is long polling over HTTPS. The one WebSocket is a client's — the Kubernetes executor's `exec` to its cluster's API server, `wss` only, over TLS with the cluster's CA and the service account's token, the subprotocol `v5.channel.k8s.io` required and checked in the answer.",
        "Rien n'accepte de WebSocket : le protocole des agents est du long polling sur HTTPS. Le seul WebSocket est celui d'un client — l'`exec` de l'exécuteur Kubernetes vers le serveur d'API de son cluster, `wss` uniquement, sur TLS avec l'AC du cluster et le jeton du compte de service, le sous-protocole `v5.channel.k8s.io` exigé et vérifié dans la réponse.",
        f"{SCN}/src/kubernetes/api.rs"),

    # ------------------------------------------------------------------ V5 File Handling
    "V5.1.1": rule("done",
        "This register's annex \"Uploads and imports\" lists every route that accepts a file or a document — SARIF, coverage, test reports and their zip, "
        "build SBOMs, VEX, Semgrep rule sets, the checklist workbook, a checklist proof, the agent's result, the tracker webhook, and the 1 MiB of every other "
        "route — with its accepted types and extensions, its size ceiling, an archive's entries and inflated size, its counts, and what a refusal answers "
        "(415, 413, 400, nothing recorded). It says how a file is made safe to download: only a checklist proof is served back, as an "
        "`application/octet-stream` attachment with `nosniff`, whatever its declared type; antivirus scanning (ClamAV) is covered in V5.4.3 (on by default in `docker-compose.yml`, optional elsewhere). The ceilings it cites are "
        "held to the code by `register.py --check`.",
        "L'annexe « Téléversements et imports » de ce registre liste chaque route qui accepte un fichier ou un document — SARIF, couverture, rapports de "
        "tests et leur zip, SBOM de build, VEX, jeux de règles Semgrep, le classeur de checklist, une preuve de checklist, le résultat de l'agent, le webhook "
        "des outils de suivi, et le 1 Mio de toute autre route — avec ses types et extensions acceptés, son plafond de taille, les entrées et la taille "
        "décompressée d'une archive, ses comptes, et ce que répond un refus (415, 413, 400, rien d'enregistré). Elle dit comment un fichier est rendu sûr au "
        "téléchargement : seule une preuve de checklist est resservie, en pièce jointe `application/octet-stream` avec `nosniff`, quel que soit son type "
        "déclaré ; l'analyse antivirus (ClamAV) est décrite en V5.4.3 (active par défaut dans `docker-compose.yml`, optionnelle ailleurs). Les plafonds qu'elle cite sont tenus au code par `register.py --check`.",
        f"{SRV}/tests/imports.rs (the_ceilings_are_the_routes_own_and_refused_before_the_credential, a_body_declaring_no_length_is_counted_and_refused_past_the_ceiling, "
        "reports_a_zip_bomb_is_refused_while_it_inflates_and_records_nothing), "
        f"{DDE}/src/checklists/workbook/tests.rs (what_is_not_a_plain_xlsx_is_refused_before_a_cell_is_read, a_zip_bomb_is_refused_as_it_inflates), "
        f"{DFI}/src/rule_set/tests.rs (a_file_past_its_ceiling_and_too_many_files_are_refused), "
        f"{SRV}/tests/checklists.rs (a_project_checklist_is_opened_answered_proven_submitted_returned_and_signed_off_with_its_document), "
        "security/asvs/register.py"),
    "V5.2.1": rule("done",
        "Every body has a ceiling counted as it is read (1 MiB by default; a checklist workbook 10 MiB, a checklist proof 25 MiB, each import its own), answered 413 past it; an archive is counted again as it inflates.",
        "Chaque corps a un plafond compté à la lecture (1 Mio par défaut ; un classeur de checklist 10 Mio, une preuve de checklist 25 Mio, chaque import le sien), 413 au-delà ; une archive est recomptée à la décompression.",
        f"{SRV}/src/routes.rs, {DDE}/src/checklists/workbook/tests.rs (a_zip_bomb_is_refused_as_it_inflates)"),
    "V5.2.2": rule("partial",
        "A checklist workbook is read as what it claims to be: an Office Open XML package whose main part's content type is a spreadsheet, a legacy `.xls`, an OpenDocument file, a binary or macro-enabled workbook refused; the imports are read by their declared format and refused when they do not parse as it. A checklist proof's content is not checked against its name: it is stored opaque and only ever served as an `application/octet-stream` attachment, never rendered. A document a report plugin produced is judged on its bytes against its declared type: a PDF, UTF-8 text, an Office Open XML or OpenDocument package carrying no code and no attached template, refused otherwise.",
        "Un classeur de checklist est lu pour ce qu'il prétend être : un paquet Office Open XML dont la partie principale est un classeur, un `.xls`, un fichier OpenDocument, un classeur binaire ou à macros refusés ; les imports sont lus selon leur format déclaré et refusés s'ils ne s'y conforment pas. Le contenu d'une preuve de checklist n'est pas confronté à son nom : elle est stockée opaque et servie seulement en pièce jointe `application/octet-stream`, jamais rendue. Le document qu'un plugin de rapport produit est jugé sur ses octets, selon le type déclaré : un PDF, un texte UTF-8, un paquet Office Open XML ou OpenDocument sans code ni modèle attaché, sinon refusé.",
        f"{DDE}/src/checklists/workbook/tests.rs (what_is_not_a_plain_xlsx_is_refused_before_a_cell_is_read), "
        f"{DAS}/src/report_output/tests.rs (office_open_xml_refuses_code_and_other_types, a_pdf_starts_and_ends_as_one, text_is_utf8_without_nul_and_never_a_page), "
        f"{SRV}/tests/report_runs.rs (each_outcome_is_recorded_as_its_state_and_audited)"),
    "V5.2.3": rule("done",
        "A checklist workbook's zip is walked through counters before any part is parsed: 200 entries, 20 MiB an entry and 50 MiB together counted as the bytes come out of the inflater, a deflated entry past 100 times what it consumed refused, an archive inside it refused, a part held twice refused; the test-report import's zip has its own ceilings, and so has a report plugin's Office Open XML or OpenDocument output (a legacy binary refused before it is read as a zip, a central directory naming another part refused).",
        "Le zip d'un classeur de checklist est parcouru sous compteurs avant qu'une partie soit lue : 200 entrées, 20 Mio par entrée et 50 Mio en tout comptés à la sortie de l'inflateur, une entrée dégonflée au-delà de 100 fois ce qu'elle a consommé refusée, une archive imbriquée refusée, une partie présente deux fois refusée ; le zip de l'import de rapports de tests a ses propres plafonds, et celui d'un document Office Open XML ou OpenDocument produit par un plugin de rapport aussi (un binaire ancien refusé avant d'être lu comme zip, un répertoire central désignant une autre partie refusé).",
        f"{DDE}/src/checklists/workbook/tests.rs (a_zip_bomb_is_refused_as_it_inflates, what_is_not_a_plain_xlsx_is_refused_before_a_cell_is_read), "
        f"{DAS}/src/report_output/tests.rs (the_zip_guards, a_legacy_binary_file_is_refused_before_it_is_read_as_a_zip, "
        "a_central_directory_naming_another_part_is_refused)"),
    "V5.3.1": rule("done",
        "Uploaded files are rows of the database (`t_checklist_file`, `t_checklist_template_version.source_bytes`), never written to a folder the server serves or executes; a proof goes back only as an attachment.",
        "Les fichiers téléversés sont des lignes de la base (`t_checklist_file`, `t_checklist_template_version.source_bytes`), jamais écrits dans un dossier servi ou exécuté ; une preuve n'est rendue qu'en pièce jointe.",
        f"{SRV}/tests/checklists.rs (a_project_checklist_is_opened_answered_proven_submitted_returned_and_signed_off_with_its_document)"),
    "V5.3.2": rule("done",
        "The only files served from disk are the interface's, through `tower-http`'s `ServeDir`, which refuses a path leaving its directory; no path is built from input otherwise — an uploaded file is a row, its name a column. In the agent, a name read from what the control plane or a scanner wrote is a basename or refused: a rule file is written under its basename, an entry brought back from a scan pod is refused when it leaves its mount, passes through a link or lands on one, and a scanner's report is read only as a regular file of its own, never through a link, within the output ceiling.",
        "Les seuls fichiers servis depuis le disque sont ceux de l'interface, par `ServeDir` de `tower-http`, qui refuse un chemin sortant de son répertoire ; aucun autre chemin n'est construit à partir d'une entrée — un fichier téléversé est une ligne, son nom une colonne. Dans l'agent, un nom lu dans ce qu'a écrit le plan de contrôle ou un scanner est un nom de base ou refusé : un fichier de règles est écrit sous son nom de base, une entrée rapportée d'un pod de scan est refusée quand elle sort de son montage, passe par un lien ou aboutit sur un lien, et le rapport d'un scanner n'est lu que comme fichier ordinaire à lui, jamais à travers un lien, dans le plafond de sortie.",
        f"{SRV}/src/routes.rs, {SCN}/src/kubernetes/archives.rs (tests::a_name_out_of_the_mount_or_a_link_is_refused), {SCN}/src/rules.rs (tests::a_set_is_placed_by_basename_and_an_unobtainable_one_fails_the_step), {SCN}/src/secrets.rs (tests::a_report_through_a_link_or_past_the_ceiling_is_refused_and_a_missing_one_is_no_pass)"),
    "V5.4.1": rule("done",
        "A proof's submitted name is reduced to its last path segment, its controls removed and bounded before it is stored; the download names it in `Content-Disposition: attachment`.",
        "Le nom soumis d'une preuve est réduit à son dernier segment, ses caractères de contrôle ôtés et borné avant d'être stocké ; le téléchargement le nomme dans `Content-Disposition: attachment`.",
        f"{DDE}/src/checklists/answers.rs (links_days_and_names_are_read_at_the_edge), {SRV}/tests/checklists.rs (a_project_checklist_is_opened_answered_proven_submitted_returned_and_signed_off_with_its_document)"),
    "V5.4.2": rule("done",
        "The served name follows RFC 6266: an ASCII `filename` with quotes, backslashes and controls replaced, and the exact name percent-encoded in `filename*`.",
        "Le nom servi suit la RFC 6266 : un `filename` ASCII où guillemets, barres obliques inverses et caractères de contrôle sont remplacés, et le nom exact encodé en pourcents dans `filename*`.",
        f"{SRV}/src/routes/delivery/project_checklists.rs (a_download_names_its_file_and_nothing_else)"),
    "V5.4.3": rule("done",
        "Every uploaded file is scanned by ClamAV's clamd (`VECTISPIRE_CLAMAV_ADDRESS`, `antivirus`) once the caller is admitted and before a byte is parsed or stored: checklist proofs — "
        "the files served back — and workbooks, the SARIF, coverage, test-report and build-SBOM imports, VEX documents, and each file of a rule set on its own. Malware: 422 "
        "`upload-infected` naming the signature, nothing stored, audited `UPLOAD_INFECTED` and sent to the SIEM (`VECTI-SEC-044`). Fails closed: clamd unreachable, slow or "
        "erroring refuses the upload 503 with nothing stored, and the start stops unless clamd answers `PING` and accepts a stream as long as the largest upload. clamd is reached "
        "through the outbound guard, a private address required (it has no TLS). The shipped compose file runs it, and the Helm chart refuses to render without `clamav.address` unless "
        "`clamav.acknowledgeUnscanned` is set (`scripts/check-chart.sh`, refused case `antivirus-missing`); unset, uploads are stored unscanned and every start warns that "
        "V5.4.3 is not active. Not scanned: the agent's signed result and the tracker webhook's JSON event, no file a person chose. Proven against the pinned `clamav/clamav` "
        "image (`scripts/test-clamav.sh`, CI job `clamav`).",
        "Chaque fichier téléversé est analysé par le clamd de ClamAV (`VECTISPIRE_CLAMAV_ADDRESS`, `antivirus`) une fois l'appelant admis et avant qu'un octet n'en soit lu ou "
        "enregistré : les preuves de checklist — les fichiers resservis — et les classeurs, les imports SARIF, de couverture, de rapports de tests et de SBOM de build, les "
        "documents VEX, et chaque fichier d'un jeu de règles séparément. Logiciel malveillant : 422 `upload-infected` qui nomme la signature, rien d'enregistré, audité "
        "`UPLOAD_INFECTED` et transmis au SIEM (`VECTI-SEC-044`). Échoue fermé : un clamd injoignable, lent ou en erreur fait refuser le téléversement en 503 sans rien "
        "enregistrer, et le démarrage s'arrête sauf si clamd répond à `PING` et accepte un flux aussi long que le plus grand téléversement. clamd est joint par la garde "
        "sortante, une adresse privée exigée (il n'a pas de TLS). Le fichier compose livré le lance, et le chart Helm refuse le rendu sans `clamav.address` sauf si "
        "`clamav.acknowledgeUnscanned` est posé (`scripts/check-chart.sh`, cas refusé `antivirus-missing`) ; sans la variable, les téléversements sont enregistrés sans analyse et "
        "chaque démarrage avertit que V5.4.3 n'est pas active. Non analysés : le résultat signé de l'agent et l'événement JSON du webhook des outils de suivi, aucun fichier "
        "choisi par une personne. Prouvé contre l'image épinglée `clamav/clamav` (`scripts/test-clamav.sh`, job CI `clamav`).",
        f"{SRV}/tests/clamav.rs (the_start_pings_clamd_and_streams_the_largest_upload_to_it, an_infected_proof_is_refused_audited_and_never_stored_and_a_clean_one_is, "
        "every_other_upload_is_scanned_before_it_is_read, an_import_is_scanned_once_its_key_is_admitted_and_before_it_is_read, clamd_gone_after_the_start_refuses_the_upload_and_stores_nothing), "
        f"{SRV}/src/antivirus/clamd.rs (tests::a_stream_is_framed_in_big_endian_chunks_ended_by_a_zero_and_empty_parts_send_none, tests::a_signature_is_read_and_an_error_or_another_answer_is_no_verdict)"),

    # ------------------------------------------------------------------ V6 Authentication
    "V6.1.1": rule("done", "Documented in this register's annex, \"Limits and anti-automation\".", "Documenté dans l'annexe de ce registre, « Limites et anti-automatisation »."),
    "V6.1.2": rule("done",
        "The context-specific words are documented in the annex \"Passwords\": the product's name (`vectispire`), the installation's name (`VECTISPIRE_BRAND_NAME`) "
        "and the account's username, each with its parts of three characters or more (`domain::password_policy`) — beyond Java, which has none.",
        "Les mots propres au contexte sont documentés dans l'annexe « Mots de passe » : le nom du produit (`vectispire`), le nom de l'installation "
        "(`VECTISPIRE_BRAND_NAME`) et le nom d'utilisateur du compte, chacun avec ses parties de trois caractères ou plus (`domain::password_policy`) — "
        "au-delà de Java, qui n'en a aucun.",
        f"{DPL}/src/password_policy.rs (tests::the_embedded_list_is_the_one_its_notice_describes, tests::common_passwords_are_found_whatever_their_case_and_width, tests::a_password_built_on_a_context_word_is_found), {DPL}/src/account.rs (tests::passwords_are_refused_in_the_documented_order), {SRV}/tests/password_policy.rs (an_administrators_creation_refuses_common_and_context_passwords, an_administrators_reset_judges_the_account_it_resets, ones_own_change_refuses_common_and_context_passwords, the_bootstrap_account_is_held_to_the_same_rules)"),
    "V6.1.3": rule("done",
        "The pathways are documented together in the annex \"Authentication pathways\": password sign-in with its second factor, single sign-on (OIDC) and its one-time "
        "hand-off, integration API keys on the routes that name a scope, the agent key on the agent protocol, the SCIM token on `/scim` alone, and the three credentials "
        "that are not accounts (the tracker webhook's secret, the badge's token, the published keys' absence of one). The same throttles and ceilings hold on each door "
        "that verifies a secret, and the anonymous routes are a list a test holds against the router.",
        "Les parcours sont documentés ensemble dans l'annexe « Parcours d'authentification » : la connexion par mot de passe avec son second facteur, l'authentification "
        "unique (OIDC) et son passage de relais à usage unique, les clés d'API d'intégration sur les routes qui nomment une portée, la clé d'agent sur le protocole des "
        "agents, le jeton SCIM sur `/scim` seulement, et les trois éléments secrets qui ne sont pas des comptes (le secret du webhook des gestionnaires de tickets, le "
        "jeton du badge, l'absence d'identifiant des clés publiées). Les mêmes limitations et plafonds valent sur chaque porte qui vérifie un secret, et les routes "
        "anonymes sont une liste qu'un test confronte au routeur.",
        f"{HTTP} (every_route_refuses_the_anonymous_unless_listed), {SRV}/tests/scim.rs (scim_takes_the_token_and_nothing_else, scim_switched_off_authenticates_nobody), {SRV}/tests/single_sign_on.rs (the_sign_in_doors_are_bucketed_per_address)"),
    "V6.2.1": rule("done", "At least 12 characters, counted as Java counts them (UTF-16 units).", "Au moins 12 caractères, comptés comme en Java (unités UTF-16).", f"{HTTP} (sign_in_then_the_password_change_gate)"),
    "V6.2.2": rule("done", "`POST /api/v1/auth/change-password`, and its screen.", "`POST /api/v1/auth/change-password`, et son écran.", f"{HTTP} (sign_in_then_the_password_change_gate)"),
    "V6.2.3": rule("done", "The current password is required and verified (401 when wrong, throttled, audited).", "Le mot de passe actuel est exigé et vérifié (401 s'il est faux, limité, audité).", f"{HTTP} (sign_in_then_the_password_change_gate)"),
    "V6.2.4": rule("done",
        "Every password set — an administrator's creation and reset, one's own change, the bootstrap account — is refused when it is one of the 46,296 "
        "passwords of at least 12 characters among SecLists' million most common (Burnett's data set, public domain, redistributed under MIT), embedded "
        "deflated and read once, offline; compared after NFKC and lower-casing. 400 `password-too-common`, after the length rule. Beyond Java, which accepts them.",
        "Tout mot de passe défini — création et réinitialisation par un administrateur, changement par le titulaire, compte d'amorçage — est refusé "
        "s'il figure parmi les 46 296 mots de passe d'au moins 12 caractères du million le plus courant de SecLists (le jeu de Burnett, domaine public, "
        "redistribué sous MIT), embarqué compressé et lu une fois, hors ligne ; comparé après NFKC et passage en minuscules. 400 `password-too-common`, "
        "après la règle de longueur. Au-delà de Java, qui les accepte.",
        f"{DPL}/src/password_policy.rs (tests::the_embedded_list_is_the_one_its_notice_describes, tests::common_passwords_are_found_whatever_their_case_and_width, tests::a_password_built_on_a_context_word_is_found), {DPL}/src/account.rs (tests::passwords_are_refused_in_the_documented_order), {SRV}/tests/password_policy.rs (an_administrators_creation_refuses_common_and_context_passwords, an_administrators_reset_judges_the_account_it_resets, ones_own_change_refuses_common_and_context_passwords, the_bootstrap_account_is_held_to_the_same_rules)"),
    "V6.2.5": rule("done", "No composition rule: any character is accepted.", "Aucune règle de composition : tout caractère est accepté.", f"{DPL}/src/account.rs (tests::passwords_are_refused_in_the_documented_order)"),
    "V6.2.6": rule("done", "Every password field is `type=password`.", "Chaque champ de mot de passe est `type=password`.", f"{UI}/tests/render.rs (the_sign_in_renders_in_both_languages_with_a_password_field, the_password_change_asks_for_the_current_one)"),
    "V6.2.7": rule("done", "Nothing blocks pasting; the fields carry `autocomplete` hints for password managers.", "Rien n'empêche de coller ; les champs portent des indications `autocomplete` pour les gestionnaires de mots de passe.", f"{UI}/tests/render.rs (the_sign_in_renders_in_both_languages_with_a_password_field)"),
    "V6.2.8": rule("done", "The password is hashed and verified exactly as received: no trimming, no case change, no truncation (Argon2 has no length limit).", "Le mot de passe est haché et vérifié tel que reçu : ni rognage, ni changement de casse, ni troncature (Argon2 n'a pas de limite de longueur).", f"{CRY}/src/password.rs (tests::round_trip_and_the_java_shape)"),
    "V6.2.9": rule("done", "No maximum length below the 1 MiB body limit.", "Aucune longueur maximale en deçà de la limite de corps de 1 Mio.", f"{CRY}/src/password.rs (tests::round_trip_and_the_java_shape)"),
    "V6.2.10": rule("done", "No periodic rotation is required.", "Aucune rotation périodique n'est exigée."),
    "V6.2.11": rule("done",
        "A password made of the product's name, the installation's name or the username with only digits or symbols added is refused at every place one "
        "is set (400 `password-built-on-username`, `-brand`, `-product`); a word among other letters is accepted. See V6.1.2 and the annex \"Passwords\".",
        "Un mot de passe fait du nom du produit, du nom de l'installation ou du nom d'utilisateur avec seulement des chiffres ou des symboles ajoutés "
        "est refusé partout où un mot de passe est défini (400 `password-built-on-username`, `-brand`, `-product`) ; un mot parmi d'autres lettres est "
        "accepté. Voir V6.1.2 et l'annexe « Mots de passe ».",
        f"{DPL}/src/password_policy.rs (tests::the_embedded_list_is_the_one_its_notice_describes, tests::common_passwords_are_found_whatever_their_case_and_width, tests::a_password_built_on_a_context_word_is_found), {DPL}/src/account.rs (tests::passwords_are_refused_in_the_documented_order), {SRV}/tests/password_policy.rs (an_administrators_creation_refuses_common_and_context_passwords, an_administrators_reset_judges_the_account_it_resets, ones_own_change_refuses_common_and_context_passwords, the_bootstrap_account_is_held_to_the_same_rules)"),
    "V6.2.12": rule("partial",
        "Every password set — the bootstrap account, an administrator's creation and reset, one's own change — is looked up, after every other rule, "
        "in the operator's copy of Have I Been Pwned's SHA-1 list (`VECTISPIRE_BREACHED_PASSWORDS_FILE`, ordered by hash), **offline**: the SHA-1 of the "
        "password as typed, searched on disk by bisection on a blocking thread, nothing sent anywhere; on it, 400 `password-breached`. The file is checked "
        "at the start (a regular file, `SHA1:COUNT` lines, ordered by hash on a sample — the list ordered by prevalence is refused) and one that fails stops "
        "it; a lookup that cannot read it sets no password (500). The one way a new password becomes a hash goes through the lookup (`Access::hash_new_password`). "
        "Without the variable there is no such check, and the start logs it: the list is the operator's to download and refresh. Beyond Java, which checks nothing.",
        "Chaque mot de passe défini — le compte d'amorçage, la création et la réinitialisation par un administrateur, le changement par son titulaire — est "
        "cherché, après toutes les autres règles, dans la copie qu'a l'opérateur de la liste SHA-1 de Have I Been Pwned (`VECTISPIRE_BREACHED_PASSWORDS_FILE`, "
        "triée par empreinte), **hors ligne** : le SHA-1 du mot de passe tel que saisi, cherché sur le disque par dichotomie sur un fil bloquant, rien n'est envoyé ; "
        "s'il y figure, 400 `password-breached`. Le fichier est vérifié au démarrage (un fichier ordinaire, des lignes `SHA1:NOMBRE`, triées par empreinte sur un "
        "échantillon — la liste triée par fréquence est refusée) et un fichier en défaut l'arrête ; une recherche qui ne peut pas le lire ne définit aucun mot de "
        "passe (500). Le seul chemin par lequel un nouveau mot de passe devient une empreinte passe par la recherche (`Access::hash_new_password`). Sans la "
        "variable, pas de ce contrôle, et le démarrage le signale : la liste est à l'opérateur de la télécharger et de la renouveler. Au-delà de Java, qui ne vérifie rien.",
        f"{SRV}/src/services/breached_passwords.rs (tests::a_listed_password_is_found_wherever_it_sorts_and_another_is_not, tests::a_list_ordered_by_prevalence_is_refused_at_the_start, "
        f"tests::a_file_that_is_not_the_sha1_list_is_refused_at_the_start, tests::a_line_that_breaks_the_format_fails_the_lookup_closed), "
        f"{SRV}/tests/password_policy.rs (a_breached_password_is_refused_at_every_door_and_others_pass, a_list_that_cannot_be_read_any_more_sets_no_password)"),
    "V6.3.1": rule("done",
        "Java's ceilings — 5 failures an account from one client, 50 from everywhere, 20 a client across accounts, 15 minutes, each a setting "
        "(`VECTISPIRE_SIGN_IN_FAILURES_*`) — answered 429 with `Retry-After`, **counted in `t_login_attempt` by every instance**: each attempt writes its failure "
        "and commits before it counts, so attempts sent together admit at most the ceiling. The account's ceiling from everywhere is a budget: past it, a client "
        "that signed in to the account within `VECTISPIRE_SIGN_IN_KNOWN_CLIENT_RETENTION` (`t_sign_in_client`) goes on to the password, any other is refused "
        "`account-throttled` before any derivation unless it sends the second factor with the password — answered at a one-second deadline whatever was wrong. "
        "In front of them, Java's per-address bucket (`LoginRateLimitFilter`): ten attempts a minute per address (its /64 in IPv6) on every door that verifies a "
        "secret, the hand-off's exchange and single sign-on's start and callback included, before any lookup — per process, as Java's. The start holds an "
        "authorization request in memory: each address keeps at most eight, a new one dropping its own oldest, and past ten thousand the oldest anywhere goes — "
        "never a start refused, which one client could otherwise cause for everybody. The second factor's live challenges are three per account (a new one drops "
        "the account's oldest) under the shared ceiling: one password, a person's own, cannot fill it for every other account. Wrong second-factor codes are "
        "counted twice, 5 in 15 minutes and 20 in 24 hours: the flat short ceiling alone left whoever holds the password 480 guesses a day, and a right code "
        "clears the short count only. A refusal the throttle answers before checking anything writes one audit entry per client and window, not one per "
        "attempt — the trail is chained and never purged.",
        "Les plafonds Java — 5 échecs par compte depuis un client, 50 depuis partout, 20 par client tous comptes confondus, 15 minutes, chacun réglable "
        "(`VECTISPIRE_SIGN_IN_FAILURES_*`) — répondus 429 avec `Retry-After`, **comptés dans `t_login_attempt` par toutes les instances** : chaque tentative écrit "
        "son échec et le valide avant de compter, si bien que des tentatives envoyées ensemble n'en admettent jamais plus que le plafond. Le plafond du compte depuis "
        "partout est un budget : au-delà, un client qui s'est connecté au compte depuis moins de `VECTISPIRE_SIGN_IN_KNOWN_CLIENT_RETENTION` (`t_sign_in_client`) "
        "va jusqu'au mot de passe, tout autre est refusé `account-throttled` avant toute dérivation sauf s'il envoie le second facteur avec le mot de passe — "
        "répondu à une échéance d'une seconde quoi qu'il fût faux. Devant eux, le seau par adresse de Java (`LoginRateLimitFilter`) : dix tentatives par minute et "
        "par adresse (son /64 en IPv6) sur chaque porte qui vérifie un secret, l'échange du relais et le départ et le retour de l'authentification unique compris, "
        "avant toute recherche — par processus, comme en Java. Le départ garde une demande d'autorisation en mémoire : chaque adresse en garde au plus huit, "
        "une nouvelle évinçant sa plus ancienne, et au-delà de dix mille la plus ancienne de toutes part — jamais un départ refusé, ce qu'un seul client "
        "pourrait sinon provoquer pour tous. Les défis du second facteur en attente sont trois par compte (un nouveau évince le plus ancien du compte) sous le "
        "plafond commun : un mot de passe, le sien propre, ne peut le remplir pour tous les autres comptes. Les mauvais codes du second facteur sont comptés "
        "deux fois, 5 en 15 minutes et 20 en 24 heures : le plafond court seul laissait à qui détient le mot de passe 480 essais par jour, et un bon code ne "
        "vide que le compteur court. Un refus que la limitation répond avant de rien vérifier écrit une entrée d'audit par client et par fenêtre, non une par "
        "tentative — le journal est chaîné et jamais purgé.",
        f"{HTTP} (failures_are_uniform_throttled_and_audited), {SRV}/tests/access.rs (three_codes_a_challenge_five_an_account, "
        f"wrong_codes_are_counted_over_a_day_and_a_right_one_does_not_clear_them), {SRV}/tests/single_sign_on.rs (the_sign_in_doors_are_bucketed_per_address, "
        f"the_single_sign_on_routes_are_bucketed_per_address), {SRV}/src/services/single_sign_on.rs (tests::one_address_cannot_deny_another), "
        f"{STO}/tests/mfa_challenges.rs (one_account_cannot_fill_the_ceiling), "
        f"{SRV}/tests/deployment_controls.rs (two_instances_count_the_same_failures, attempts_sent_together_never_exceed_the_ceiling, "
        "past_the_budget_only_a_known_client_reaches_the_password, past_the_budget_the_second_factor_opens_the_way), "
        f"{DOM}/tests/regression_client_address.rs (every_counter_key_is_the_jvms)"),
    "V6.3.2": rule("done",
        "No default password or pre-seeded account: the first account is created only from `VECTISPIRE_BOOTSTRAP_USERNAME`/`_PASSWORD` (compose and Helm default the username to `admin` while requiring an operator-supplied password via `:?` / Secret), and must change its password at first sign-in.",
        "Aucun mot de passe par défaut ni compte pré-rempli : le premier compte n'est créé qu'à partir de `VECTISPIRE_BOOTSTRAP_USERNAME`/`_PASSWORD` (compose et Helm mettent `admin` par défaut comme nom d'utilisateur tout en exigeant un mot de passe fourni par l'opérateur via `:?` / Secret), et doit changer son mot de passe à la première connexion.",
        f"{DB} (users_sessions_and_settings)"),
    "V6.3.3": rule("partial",
        "A second factor (TOTP, with backup codes) is open to every account and, once enrolled, owed at every sign-in: the password step opens no session. "
        "**Every role but a plain account's must have one** (`Role::owes_second_factor`: the administrators, the governor, the CISO, the auditor, the audit reader, the security champion and the developer): a session its password opened without a second factor (`t_session.second_factor`) may only enrol one and sign out — "
        "every other route answers 403 `second-factor-required`, decided once by the `Caller<R>` extractor (`session::Standing`) —; the enrolment ends that session, "
        "and the next sign-in proves the password and the code; a role change closes the account's sessions; such an account does not remove its own factor but "
        "replaces it (`POST /api/v1/auth/mfa/replace`, any account: from a session that proved the factor, with the password, a code of the new secret and a "
        "current code or a backup code; the other sessions ended), so it is never without one; its "
        "sign-on through the provider is refused unless the token states a second factor (`amr`/`acr`). For a plain account it stays its choice: "
        "no setting makes it mandatory for a password; behind a provider, `VECTISPIRE_PASSWORD_LOGIN=false` leaves single sign-on as the only door, and "
        "`VECTISPIRE_OIDC_REQUIRE_MFA` refuses a sign-on whose token states no second factor.",
        "Un second facteur (TOTP, avec codes de secours) est ouvert à chaque compte et, une fois enrôlé, exigé à chaque connexion : l'étape du mot de passe n'ouvre "
        "aucune session. **Tout rôle autre que simple compte doit en avoir un** (`Role::owes_second_factor` : les administrateurs, le gouverneur, le CISO, l'auditeur, le lecteur d'audit, le champion sécurité et le développeur) : une session que son mot de passe a ouverte sans second facteur (`t_session.second_factor`) ne peut "
        "qu'en enrôler un et se déconnecter — toute autre route répond 403 `second-factor-required`, décidé une fois par l'extracteur `Caller<R>` "
        "(`session::Standing`) — ; l'enrôlement termine cette session, et la connexion suivante prouve le mot de passe et le code ; un changement de rôle ferme les sessions "
        "du compte ; un tel compte ne retire pas son propre facteur mais le remplace (`POST /api/v1/auth/mfa/replace`, tout compte : depuis une session qui a "
        "prouvé le facteur, avec le mot de passe, un code du nouveau secret et un code courant ou de secours ; les autres sessions fermées), si bien qu'il n'est "
        "jamais sans facteur ; sa connexion par le fournisseur est refusée si le jeton n'atteste aucun "
        "second facteur (`amr`/`acr`). Pour un simple compte, cela reste son choix : aucun paramètre ne le rend obligatoire pour un mot de passe ; derrière un "
        "fournisseur, `VECTISPIRE_PASSWORD_LOGIN=false` laisse l'authentification unique seule porte, et `VECTISPIRE_OIDC_REQUIRE_MFA` refuse une connexion dont le "
        "jeton n'atteste aucun second facteur.",
        f"{SRV}/tests/sessions.rs (an_administrator_without_a_second_factor_only_enrols, an_administrators_session_without_the_factor_it_holds_lapses, "
        "the_bootstrap_account_changes_its_password_then_enrols, a_promotion_and_a_reset_lead_to_an_enrolment), "
        f"{SRV}/tests/single_sign_on.rs (an_administrator_signs_on_only_with_the_providers_second_factor), "
        f"{STO}/tests/sign_on.rs (an_administrator_signs_on_with_the_providers_second_factor), "
        f"{SRV}/tests/access.rs (enrolment_then_a_sign_in_in_two_steps, a_lone_administrator_replaces_its_own_factor), "
        f"{DPL}/src/session.rs (tests::a_privileged_session_without_a_second_factor_only_enrols)"),
    "V6.3.4": rule("done", "See V6.1.3: the router's anonymous routes are listed and tested.", "Voir V6.1.3 : les routes anonymes du routeur sont listées et testées.", f"{HTTP} (every_route_refuses_the_anonymous_unless_listed)"),
    "V6.4.1": rule("partial",
        "No initial password is generated: the bootstrap account's is the operator's, and one an administrator types when creating or resetting an account is held to the"
        " password policy. Either must be changed at first sign-in — every route but `me`, sign-out and the change answers 403 `password-change-required` — after which "
        "it is gone. It does not expire if never used.",
        "Aucun mot de passe initial n'est généré : celui du compte d'amorçage est celui de l'opérateur, et celui qu'un administrateur saisit en créant ou en "
        "réinitialisant un compte est tenu à la politique des mots de passe. L'un comme l'autre doit être changé à la première connexion — toute route hormis `me`, la "
        "déconnexion et le changement répond 403 `password-change-required` —, après quoi il disparaît. Il n'expire pas s'il n'est jamais utilisé.",
        f"{HTTP} (sign_in_then_the_password_change_gate), {SRV}/tests/administration.rs (accounts_are_created_changed_and_deleted)"),
    "V6.4.2": rule("done", "No hint and no secret question.", "Ni indice ni question secrète."),
    "V6.4.3": rule("partial",
        "No self-service reset of a forgotten password. An administrator's reset leaves the account's second factor in place — the next sign-in still owes its code — closes its sessions and revokes its keys; the reset of an approver's password waits for a second administrator under four-eyes.",
        "Aucune réinitialisation en libre-service d'un mot de passe oublié. La réinitialisation par un administrateur laisse le second facteur du compte en place — la connexion suivante exige toujours son code —, ferme ses sessions et révoque ses clés ; celle du mot de passe d'un approbateur attend un second administrateur en double validation.",
        f"{SRV}/tests/access.rs (account_requests_are_filed_and_decided_by_another_administrator)"),
    "V6.4.4": rule("partial",
        "A lost phone with a backup code left is recovered by its owner alone: signed in with the password and a backup code, the person replaces the factor "
        "(`POST /api/v1/auth/mfa/replace`) with the password, a code of the new secret and a second backup code as proof of the current factor — the same proof "
        "as the sign-in, the backup code spent, the wrong ones on the sign-in's budget —; new backup codes are issued, the old ones void, the other sessions "
        "ended, audited `USER_UPDATED`. With every backup code lost too, the factor is reset by an administrator only (`DELETE /api/v1/users/{id}/second-factor`, "
        "never on one's own account, audited, the sessions closed) and the person enrols again with the password and a first code; the proofing of the person "
        "is the administrator's, outside the application. When no other active administrator holds a factor — a lone administrator who lost both —, "
        "the server's operator runs `vectispire reset-second-factor <username> --confirm <username>`: the screen's reset in one transaction, refused while "
        "another administrator could make it (unless `--force`), on an unknown or deactivated account, and audited in the chain, the mirror and the SIEM "
        "under the operator and the host. No route, no setting: a subcommand of the binary, for whoever already holds the server and the database.",
        "Un téléphone perdu alors qu'il reste un code de secours est rétabli par son titulaire seul : connecté avec le mot de passe et un code de secours, il "
        "remplace le facteur (`POST /api/v1/auth/mfa/replace`) avec le mot de passe, un code du nouveau secret et un second code de secours comme preuve du "
        "facteur actuel — la même preuve qu'à la connexion, le code de secours consommé, les erreurs sur le budget de la connexion — ; de nouveaux codes de "
        "secours sont émis, les anciens annulés, les autres sessions fermées, audité `USER_UPDATED`. Si tous les codes de secours sont perdus aussi, le facteur "
        "n'est réinitialisé que par un administrateur (`DELETE /api/v1/users/{id}/second-factor`, jamais sur son propre compte, audité, sessions fermées) et la "
        "personne s'enrôle à nouveau avec son mot de passe et un premier code ; la vérification de l'identité de la personne revient à l'administrateur, hors "
        "de l'application. Quand aucun autre administrateur actif n'a de facteur — un administrateur seul qui a tout perdu —, "
        "l'exploitant du serveur lance `vectispire reset-second-factor <nom> --confirm <nom>` : la réinitialisation de l'écran en une transaction, refusée tant "
        "qu'un autre administrateur pourrait la faire (sauf `--force`), sur un compte inconnu ou désactivé, et auditée dans la chaîne, le miroir et le SIEM "
        "sous le nom de l'exploitant et de la machine. Ni route ni réglage : une sous-commande du binaire, pour qui tient déjà le serveur et la base.",
        f"{SRV}/tests/administration.rs (the_password_requirement_and_the_second_factor), "
        f"{SRV}/tests/access.rs (a_factor_is_replaced_on_proof_of_the_current_one, replacing_is_throttled_like_sign_in), "
        f"{STO}/tests/mfa_challenges.rs (a_replacement_writes_only_over_the_proved_factor), "
        f"{SRV}/tests/second_factor_reset.rs (a_lone_administrators_factor_is_reset_audited_and_mirrored, another_administrator_with_a_factor_is_the_way_unless_forced, every_refusal_changes_nothing)"),
    "V6.5.1": rule("done",
        "A TOTP code is accepted only for a time step past the last one the account used (a conditional write): the same code opens one session, not two, and an older one none; a backup code is spent by a conditional replacement of the sealed list, once.",
        "Un code TOTP n'est accepté que pour un pas de temps postérieur au dernier utilisé par le compte (écriture conditionnelle) : un même code ouvre une session, pas deux, et un code plus ancien aucune ; un code de secours est consommé par un remplacement conditionnel de la liste scellée, une fois.",
        f"{SRV}/tests/access.rs (enrolment_then_a_sign_in_in_two_steps, a_step_advances_only_forward)"),
    "V6.5.2": rule("partial",
        "The backup codes (8 characters of 36, about 41 bits) are sealed with AES-256-GCM under the encryption key, bound to their account — not hashed with a password hash: it is the Java control plane's stored format, carried over by the migration, and the codes are compared in constant time once opened.",
        "Les codes de secours (8 caractères parmi 36, environ 41 bits) sont scellés en AES-256-GCM sous la clé de chiffrement, liés à leur compte — pas hachés par un hachage de mot de passe : c'est le format stocké du plan de contrôle Java, repris par la migration, et les codes sont comparés en temps constant une fois ouverts.",
        f"{CRY}/src/cipher.rs (tests::second_factor_secrets_are_sealed_as_the_jvm_seals_them)"),
    "V6.5.3": rule("done",
        "The TOTP seed (160 bits) and the backup codes come from the OS's CSPRNG (`OsRng`), a backup code's characters drawn uniformly by rejection.",
        "La graine TOTP (160 bits) et les codes de secours viennent du générateur cryptographique du système (`OsRng`), les caractères d'un code de secours tirés uniformément par rejet.",
        f"{CRY}/src/totp.rs (tests::a_secret_is_160_bits_of_base32, tests::backup_codes_are_eight_distinct_and_shaped)"),
    "V6.5.4": rule("done",
        "Backup codes carry about 41 bits (8 characters of 36); a TOTP code six digits.",
        "Les codes de secours portent environ 41 bits (8 caractères parmi 36) ; un code TOTP six chiffres.",
        f"{CRY}/src/totp.rs (tests::backup_codes_are_eight_distinct_and_shaped)"),
    "V6.5.5": rule("partial",
        "A TOTP code belongs to a 30-second step, but a step either side is accepted for the clocks' drift, as on the Java control plane — up to 90 seconds; the challenge between the password and the code lives five minutes and three codes.",
        "Un code TOTP appartient à un pas de 30 secondes, mais un pas de part et d'autre est accepté pour la dérive des horloges, comme sur le plan de contrôle Java — jusqu'à 90 secondes ; le défi entre le mot de passe et le code vit cinq minutes et trois codes.",
        f"{CRY}/tests/regression_totp.rs (the_window_and_the_reading_of_a_code_are_the_jvms), {SRV}/tests/access.rs (three_codes_a_challenge_five_an_account)"),
    "V6.6": rule("na", "No out-of-band authentication (SMS, push).", "Aucune authentification hors bande (SMS, push)."),
    "V6.8.1": rule("done",
        "One identity provider. An account is identified by the provider's `sub`, bound once and never moved (`keycloak_id`, unique). The first binding "
        "is made on an email address the provider verified — a `preferred_username` is whatever the realm lets a person choose, and counts only where "
        "`VECTISPIRE_OIDC_REALM_CONTROLS_USERNAMES` states that the realm's administrators alone set usernames — and is refused for a privileged account, "
        "one with a local second factor, one the directory lowered, a name the collation merely resembles; altogether with `VECTISPIRE_OIDC_LINK_BY_CLAIM=false`. "
        "A bound account signs in through the provider only: its local password opens no session, answered as a wrong one.",
        "Un seul fournisseur d'identité. Un compte est identifié par le `sub` du fournisseur, lié une fois et jamais déplacé (`keycloak_id`, unique). La "
        "première liaison se fait sur une adresse e-mail que le fournisseur a vérifiée — un `preferred_username` est ce que le royaume laisse chacun choisir, et "
        "ne compte que si `VECTISPIRE_OIDC_REALM_CONTROLS_USERNAMES` déclare que seuls les administrateurs du royaume fixent les noms — et elle est refusée "
        "pour un compte privilégié, un compte à second facteur local, un compte que l'annuaire a rétrogradé, un nom que la collation ne fait que rapprocher ; "
        "entièrement avec `VECTISPIRE_OIDC_LINK_BY_CLAIM=false`. "
        "Un compte lié ne se connecte que par le fournisseur : son mot de passe local n'ouvre aucune session, et reçoit la réponse d'un mot de passe erroné.",
        f"{SRV}/tests/single_sign_on.rs (the_binding_rules_hold_at_the_callback, the_operators_switches_decide_the_binding, a_bound_account_no_longer_signs_in_with_its_password, "
        f"by_default_only_a_verified_email_links_an_account), {DPL}/src/oidc.rs (tests::a_username_links_only_where_the_realm_controls_it), "
        f"{STO}/tests/sign_on.rs (concurrent_first_sign_ons_are_decided_under_the_lock)"),
    "V6.8.2": rule("done",
        "Every ID token's signature is verified against the provider's published keys — RS256 only, `none`, `HS256`, a critical header or a key the token carries refused; an unsigned or forged token completes nothing.",
        "La signature de chaque jeton d'identité est vérifiée contre les clés publiées du fournisseur — RS256 seulement, `none`, `HS256`, un en-tête critique ou une clé portée par le jeton refusés ; un jeton non signé ou forgé n'aboutit à rien.",
        f"{CRY}/tests/oidc.rs (a_token_the_provider_did_not_sign_is_refused), {SRV}/tests/single_sign_on.rs (the_id_token_is_held_to_its_signature_and_claims)"),
    "V6.8.4": rule("done",
        "The provider's `amr` (RFC 8176) or an `acr` level the operator names is read at every sign-on, recorded in its audit entry, and required with `VECTISPIRE_OIDC_REQUIRE_MFA` — checked before anything is bound.",
        "L'`amr` du fournisseur (RFC 8176) ou un niveau `acr` que l'opérateur nomme est lu à chaque connexion, consigné dans son entrée d'audit, et exigé avec `VECTISPIRE_OIDC_REQUIRE_MFA` — vérifié avant toute liaison.",
        f"{SRV}/tests/single_sign_on.rs (the_operators_switches_decide_the_binding)"),
    "V6.8.3": rule("na", "No SAML.", "Pas de SAML."),

    # ------------------------------------------------------------------ V7 Session Management
    "V7.1.1": rule("done", "60 minutes idle, 12 hours absolute — documented in the annex \"Sessions\".", "60 minutes d'inactivité, 12 heures au plus — documenté dans l'annexe « Sessions ».", f"{DPL}/src/session.rs (lifetimes_are_exclusive_bounds)"),
    "V7.1.2": rule("done", "Documented in the annex \"Sessions\": concurrent sessions are not limited.", "Documenté dans l'annexe « Sessions » : les sessions parallèles ne sont pas limitées."),
    "V7.1.3": rule("done",
        "One federated system, the operator's OIDC provider; the annex \"Sessions\" says how the two lifetimes relate: a sign-on opens a Vectispire session of its own, "
        "held to the same 60 minutes idle and 12 hours absolute as a password's; it does not end with the provider's session, nor does signing out of Vectispire end the "
        "provider's (no back-channel or RP-initiated logout); once it expires, the person goes through the provider again, which decides whether to ask for credentials.",
        "Un seul système fédéré, le fournisseur OIDC de l'opérateur ; l'annexe « Sessions » dit comment les deux durées de vie s'articulent : une authentification unique ouvre une session Vectispire propre, tenue aux mêmes 60 minutes d'inactivité et 12 heures absolues que celle d'un mot de passe ; elle ne se termine pas avec la session du fournisseur, et se déconnecter de Vectispire ne termine pas celle du fournisseur (ni déconnexion par canal arrière ni initiée par l'application) ; une fois expirée, la personne repasse par le fournisseur, qui décide de redemander ou non ses identifiants."),
    "V7.2.1": rule("done", "Every request's token is looked up on the server (`Caller<R>`), its account re-read and checked active.", "Le jeton de chaque requête est recherché côté serveur (`Caller<R>`), son compte relu et vérifié actif.", f"{HTTP} (every_route_refuses_the_anonymous_unless_listed)"),
    "V7.2.2": rule("done", "Reference tokens, generated at sign-in, stored as their SHA-256 only.", "Jetons de référence, générés à la connexion, stockés sous leur seul SHA-256.", f"{HTTP} (sign_in_then_the_password_change_gate)"),
    "V7.2.3": rule("done", "256 bits from the operating system's CSPRNG (`OsRng`).", "256 bits issus du générateur cryptographique du système (`OsRng`).", f"{CRY}/src/token.rs (tokens_are_256_bits_and_stored_hashed)"),
    "V7.2.4": rule("done",
        "Each sign-in issues a new token; a client cannot choose one (no token is accepted before authentication), so there is no session to fix.",
        "Chaque connexion émet un nouveau jeton ; un client ne peut pas en choisir (aucun jeton n'est accepté avant l'authentification), il n'y a donc pas de session à fixer.",
        f"{HTTP} (sign_in_then_the_password_change_gate)"),
    "V7.3.1": rule("done",
        "60 minutes idle; an idle session's row is deleted at its next use, and one past its lifetime never presented again by the hourly housekeeping.",
        "60 minutes d'inactivité ; la ligne d'une session inactive est supprimée à son usage suivant, "
        "et celle d'une session expirée jamais représentée par le ménage horaire.",
        f"{HTTP} (sessions_expire_idle_and_absolute), {SRV}/tests/housekeeping.rs (expired_authentication_rows_go_and_live_ones_stay)"),
    "V7.3.2": rule("done", "12 hours from sign-in, whatever the activity.", "12 heures après la connexion, quelle que soit l'activité.", f"{DPL}/src/session.rs (lifetimes_are_exclusive_bounds)"),
    "V7.4.1": rule("done", "Sign-out deletes the session's row; the token answers 401 afterwards.", "La déconnexion supprime la ligne de session ; le jeton répond 401 ensuite.", f"{HTTP} (sign_in_then_the_password_change_gate)"),
    "V7.4.2": rule("done", "A deactivated account's token is refused at the next request (the account is re-read each time); deleting an account cascades to its sessions.", "Le jeton d'un compte désactivé est refusé à la requête suivante (le compte est relu à chaque fois) ; supprimer un compte supprime ses sessions en cascade.", f"{SRV}/tests/administration.rs (a_role_change_and_a_deactivation_revoke_the_account_s_keys)"),
    "V7.4.3": rule("done",
        "A password change closes every other session of the account, without being asked; after enrolling or removing a second factor, **My sessions** ends every "
        "other one in a gesture (an administrator's enrolment ends the session it was made from). A sign-in waiting for its second-factor code ends with the password it proved: "
        "a password change, a reset, a deactivation — an administrator's or the directory's — delete the account's pending challenges in the same transaction.",
        "Un changement de mot de passe ferme toutes les autres sessions du compte, sans qu'il faille le demander ; après l'enrôlement ou le retrait d'un second "
        "facteur, **Mes sessions** termine toutes les autres d'un geste (l'enrôlement d'un administrateur termine la session d'où il a été fait). Une connexion en attente "
        "de son code de second facteur prend fin avec le mot de passe qu'elle a prouvé : un changement de mot de passe, une réinitialisation, une désactivation — par un "
        "administrateur ou par l'annuaire — suppriment les défis en attente du compte dans la même transaction.",
        f"{HTTP} (sign_in_then_the_password_change_gate), {SRV}/tests/sessions.rs (a_person_lists_and_ends_their_own_sessions), "
        f"{STO}/tests/mfa_challenges.rs (a_challenge_does_not_outlive_what_shuts_its_holder_out)"),
    "V7.4.4": rule("done", "Sign-out is in the menu of every authenticated screen.", "La déconnexion figure dans le menu de chaque écran authentifié.", f"{UI}/tests/render.rs (the_password_change_asks_for_the_current_one)"),
    "V7.4.5": rule("done",
        "An administrator closes an individual account's sessions: deactivating it, resetting its password or its second factor, or changing its role closes every "
        "session it holds in the same transaction, drops pending second-factor challenges, and revokes the API keys it owns, each named in the audit log — and the account list shows each account's open sessions. There is no gesture that "
        "closes every account's sessions at once.",
        "Un administrateur ferme les sessions d'un compte : le désactiver, réinitialiser son mot de passe ou son second facteur, ou changer son rôle ferme toutes ses "
        "sessions dans la même transaction, supprime les défis de second facteur en attente et révoque les clés API qu'il possède, chacune nommée au journal d'audit — et la liste des comptes montre les sessions ouvertes de chacun. Aucun geste ne "
        "ferme d'un coup les sessions de tous les comptes.",
        f"{SRV}/tests/administration.rs (accounts_are_created_changed_and_deleted, a_role_change_and_a_deactivation_revoke_the_account_s_keys, the_password_requirement_and_the_second_factor)"),
    "V7.5.1": rule("done",
        "Every attribute a person changes on their own account that affects authentication asks for proof again: the password change asks the current password, enrolling"
        " a second factor asks the current password and a first code, removing it asks a current or a backup code — each attempt counted against the sign-in's budgets. "
        "The e-mail address and the role are changed by an administrator only.",
        "Tout attribut de son propre compte qui touche à l'authentification redemande une preuve : le changement de mot de passe exige l'actuel, l'enrôlement d'un second"
        " facteur exige le mot de passe actuel et un premier code, son retrait un code courant ou de secours — chaque tentative comptée sur les budgets de la connexion. "
        "L'adresse électronique et le rôle ne sont changés que par un administrateur.",
        f"{HTTP} (sign_in_then_the_password_change_gate), {SRV}/tests/access.rs (enrolment_then_a_sign_in_in_two_steps, disabling_is_throttled_like_sign_in)"),
    "V7.5.2": rule("done",
        "**My account → My sessions** (`GET /api/v1/me/sessions`) lists one's live sessions — when each began and was last used, when it ends, the address and "
        "browser it was opened from, which one is this — each named by a random id (`t_session.public_id`), never by its token or the token's hash. One is ended "
        "(`DELETE /api/v1/me/sessions/{id}`), or every other one (`?others=true`); another account's id is an absence (404). Ending another session asks a sign-in "
        "within the last five minutes — the factors authenticated again —, else 403 `reauthentication-required` and the screen signs in again; ending this one is "
        "signing out. Each ending is audited (`SESSION_ENDED`). Beyond Java, which had no such screen.",
        "**Mon compte → Mes sessions** (`GET /api/v1/me/sessions`) liste ses sessions actives — quand chacune a commencé et servi pour la dernière fois, quand "
        "elle prend fin, l'adresse et le navigateur d'où elle a été ouverte, laquelle est celle-ci —, chacune nommée par un identifiant aléatoire "
        "(`t_session.public_id`), jamais par son jeton ni l'empreinte du jeton. On en termine une (`DELETE /api/v1/me/sessions/{id}`), ou toutes les autres "
        "(`?others=true`) ; l'identifiant d'un autre compte est une absence (404). Terminer une autre session demande une connexion dans les cinq dernières minutes — "
        "les facteurs authentifiés de nouveau —, sinon 403 `reauthentication-required` et l'écran fait se reconnecter ; terminer celle-ci, c'est se déconnecter. "
        "Chaque fin est journalisée (`SESSION_ENDED`). Au-delà de Java, qui n'avait pas cet écran.",
        f"{SRV}/tests/sessions.rs (a_person_lists_and_ends_their_own_sessions), {DB} (an_accounts_live_sessions_are_listed_and_ended_by_their_owner), "
        f"{UI}/tests/render_access.rs (ones_own_sessions_are_listed_with_this_one_marked)"),
    "V7.6.1": rule("partial",
        "Behaves as the annex \"Sessions\" documents (V7.1.3): the Vectispire session's lifetime is its own and every expiry sends the person back through the provider. "
        "Vectispire neither asks the provider for a maximum age (`max_age`) nor reads `auth_time`: how long may pass between two authentications at the provider is the "
        "provider's policy, not enforced here.",
        "Se comporte comme l'annexe « Sessions » le documente (V7.1.3) : la durée de vie de la session Vectispire est la sienne et chaque expiration renvoie la personne "
        "chez le fournisseur. Vectispire ne demande pas d'âge maximal au fournisseur (`max_age`) et ne lit pas `auth_time` : le temps qui peut s'écouler entre deux "
        "authentifications chez le fournisseur relève de sa politique, non appliquée ici.",
        f"{SRV}/tests/single_sign_on.rs (a_prepared_account_signs_on_and_trades_its_handoff_once)"),
    "V7.6.2": rule("done",
        "A session is created only at the end of a sign-on the browser began by navigating to `/oauth2/authorization/oidc` — the sign-in page's button — and completed by"
        " the interface trading the one-time hand-off; Vectispire never starts an authorization request on its own, in the background or with `prompt=none`. Consent at "
        "the provider is the provider's (V10.7).",
        "Une session n'est créée qu'au terme d'une authentification unique que le navigateur a commencée en allant sur `/oauth2/authorization/oidc` — le bouton de la "
        "page de connexion — et que l'interface a achevée en échangeant le relais à usage unique ; Vectispire ne lance jamais de lui-même une demande d'autorisation, en "
        "arrière-plan ou avec `prompt=none`. Le consentement chez le fournisseur relève du fournisseur (V10.7).",
        f"{SRV}/tests/single_sign_on.rs (a_prepared_account_signs_on_and_trades_its_handoff_once, a_callback_not_this_browsers_completes_nothing)"),

    # ------------------------------------------------------------------ V8 Authorization
    "V8.1.1": rule("done", "Documented in the annex \"Authorization\".", "Documenté dans l'annexe « Autorisation »."),
    "V8.1.2": rule("done",
        "Responses are typed views, and field-level rules are enforced by the settings catalogue: a credential's value leaves for nobody, a secret's only for an administrator; who may change a field is `Setting::writable_by` and the save's own `plan` — the governor's rules, the administrator's destinations — refused field by field, and a withheld value never compared with a guess. (An exhaustive field-by-field matrix outside the settings catalogue is not maintained in the annex.)",
        "Les réponses sont des vues typées, et les règles par champ sont portées par le catalogue des réglages : la valeur d'un identifiant ne sort pour personne, celle d'un secret pour un administrateur seulement ; qui peut modifier un champ est `Setting::writable_by` et le `plan` de l'enregistrement — les règles du gouverneur, les destinations de l'administrateur — refusé champ par champ, et une valeur masquée jamais comparée à une supposition. (Une matrice exhaustive champ par champ hors du catalogue des réglages n'est pas tenue dans l'annexe.)",
        f"{DPL}/src/settings/tests.rs (a_credential_leaves_for_nobody_and_a_secret_only_for_an_administrator, a_credentials_destination_moves_in_an_administrators_hands_only_when_it_moves), {SRV}/tests/configuration.rs (every_account_reads_the_catalogue_and_a_secret_only_reaches_an_administrator, the_governors_rules_and_the_administrators_destinations_are_theirs_alone), {SRV}/tests/exploration.rs (the_notification_test_is_a_leads_and_says_nothing_of_why)"),
    "V8.2.1": rule("done",
        "Each handler names its requirement as a type, `Caller<R>`; the extractor refuses before the handler runs and audits `ACCESS_DENIED`. A route without it is anonymous and listed in `ANONYMOUS`. "
        "The test reads the router's own list — every path `routes::router` declares, recorded as it is built (`routes::route_paths`) — and every method the router serves on each, "
        "so a new handler without its extractor fails it; an `ANONYMOUS` entry the router does not serve fails it too. The same sweep holds the audit reader to the trail and its own account: every other route answers it as an unserved path does.",
        "Chaque gestionnaire nomme son exigence par un type, `Caller<R>` ; l'extracteur refuse avant l'exécution du gestionnaire et audite `ACCESS_DENIED`. Une route sans lui est anonyme et listée dans `ANONYMOUS`. "
        "Le test lit la liste du routeur lui-même — chaque chemin que déclare `routes::router`, enregistré à sa construction (`routes::route_paths`) — et chaque méthode que le routeur y sert, "
        "si bien qu'un nouveau gestionnaire sans son extracteur le fait échouer ; une entrée d'`ANONYMOUS` que le routeur ne sert pas aussi. Le même parcours tient le lecteur d'audit à la piste et à son propre compte : toute autre route lui répond comme un chemin non servi.",
        f"{HTTP} (every_route_refuses_the_anonymous_unless_listed, a_role_marker_is_not_authorization, the_audit_reader_reaches_the_trail_and_its_own_account_only)"),
    "V8.2.2": rule("done",
        "A role is not authorization over data: the caller's `Visibility` (own grants, teams', projects') narrows the query before paging, and a target outside it is answered 404, never 403; a project's report is asked only by a reader of the whole project (404 otherwise), and never by the governor, who acts under no rule (403). A test reads every route's extractors from the router: one that takes a path parameter or a query from a caller who may not see every target — an account, or a key under any role — takes that caller with its visibility resolved (`Scoped`), or is named with its reason; no handler is excused otherwise, and a service that reaches a target takes that resolved allowance as a parameter.",
        "Un rôle n'autorise pas l'accès aux données : la `Visibility` de l'appelant (ses droits, ceux de ses équipes, de ses projets) restreint la requête avant la pagination, et une cible hors de celle-ci répond 404, jamais 403 ; le rapport d'un projet n'est demandé que par qui voit tout le projet (404 sinon), et jamais par le gouverneur, qui n'agit sous aucune règle (403). Un test lit les extracteurs de chaque route dans le routeur : celle qui prend un paramètre de chemin ou de requête d'un appelant susceptible de ne pas voir toutes les cibles — un compte, ou une clé sous n'importe quel rôle — prend cet appelant avec sa visibilité résolue (`Scoped`), ou est nommée avec sa raison ; aucun gestionnaire n'est excusé autrement, et un service qui atteint une cible reçoit cette visibilité résolue en paramètre.",
        f"{HTTP} (a_role_marker_is_not_authorization, gate_inputs_and_refusals, every_target_route_resolves_visibility, the_router_knows_which_callers_may_be_restricted), {DB} (visibility_follows_grants_teams_and_projects), {SRV}/tests/credentials.rs (filing_into_a_project_moves_who_sees_the_target, a_hidden_target_is_neither_filed_nor_removed), {SRV}/tests/posture.rs (every_figure_is_narrowed_before_it_is_computed, a_scope_s_compliance_is_the_contract), "
        f"{SRV}/tests/report_runs.rs (a_request_is_refused_before_anything_is_queued), "
        f"{SRV}/tests/exploration.rs (the_trail_and_the_overview_page_after_the_visibility), {DB} (the_history_page_is_a_page_of_what_the_reader_sees, allowances_read_together_equal_each_read_alone), "
        f"{SRV}/tests/checklists.rs (the_revisions_and_the_candidates_page_as_their_whole_lists)"),
    "V8.2.3": rule("done",
        "Responses are typed views (`vectispire_domain::api` and each module's), so no hidden field leaks; the settings' values are withheld field by field (V8.1.2), and the licences' estate figures — counts no route can narrow afterwards — are a 404 for a reader who does not see the whole estate.",
        "Les réponses sont des vues typées (`vectispire_domain::api` et celles de chaque module), aucun champ caché ne fuit donc ; les valeurs des réglages sont masquées champ par champ (V8.1.2), et les chiffres du parc pour les licences — des totaux qu'aucune route ne peut restreindre après coup — répondent 404 à qui ne voit pas tout le parc.",
        f"{SRV}/tests/configuration.rs (a_reader_sees_the_licences_of_their_own_targets_only, an_images_scan_that_is_a_hidden_repositorys_shows_nothing_of_that_repository), {SRV}/tests/posture.rs (the_evidence_bundle_is_verifiable_and_narrowed)"),
    "V8.3.1": rule("done", "Every decision is the server's; the interface hides what the server refuses anyway.", "Chaque décision est celle du serveur ; l'interface masque ce que le serveur refuse de toute façon.", f"{HTTP} (every_route_refuses_the_anonymous_unless_listed, every_target_route_resolves_visibility), {SRV}/tests/administration.rs (every_route_states_its_requirement)"),
    "V8.4.1": rule("na", "Single-tenant: one organisation per installation.", "Mono-locataire : une organisation par installation."),

    # ------------------------------------------------------------------ V9 Self-contained Tokens
    # Sessions are opaque reference tokens; the one self-contained token read is single sign-on's ID token.
    "V9.1.1": rule("done",
        "An ID token's contents are read only once its RS256 signature verifies against the provider's published keys.",
        "Le contenu d'un jeton d'identité n'est lu qu'une fois sa signature RS256 vérifiée contre les clés publiées du fournisseur.",
        f"{CRY}/tests/oidc.rs (a_token_the_provider_did_not_sign_is_refused)"),
    "V9.1.2": rule("done",
        "The allowlist is RS256 alone, the client's decision: `none`, `HS256` and every other `alg` refused before a key is looked at.",
        "La liste autorisée se réduit à RS256, décision du client : `none`, `HS256` et tout autre `alg` refusés avant qu'une clé soit consultée.",
        f"{CRY}/src/oidc.rs (tests::the_algorithm_is_this_clients_never_the_tokens)"),
    "V9.1.3": rule("done",
        "The keys come from the `jwks_uri` of the configured issuer's discovery document, fetched by the server through the outbound guard; `jku`, `x5u` and `jwk` headers are never read.",
        "Les clés viennent du `jwks_uri` du document de découverte de l'émetteur configuré, lu par le serveur au travers du garde sortant ; les en-têtes `jku`, `x5u` et `jwk` ne sont jamais lus.",
        f"{CRY}/tests/oidc.rs (a_token_the_provider_did_not_sign_is_refused)"),
    "V9.2.1": rule("done",
        "`exp`, `iat` and `nbf` held with sixty seconds of skew, Spring's.",
        "`exp`, `iat` et `nbf` tenus avec soixante secondes de tolérance, celles de Spring.",
        f"{DPL}/src/oidc/id_token.rs (tests::every_claim_is_held_as_spring_holds_it)"),
    "V9.2.2": rule("done",
        "Only an ID token proves who signed on — it arrives from the token endpoint, its nonce this sign-on's; the access token is never read, only handed to the user-info endpoint.",
        "Seul un jeton d'identité prouve qui s'est connecté — il arrive du point de jeton, son nonce celui de cette connexion ; le jeton d'accès n'est jamais lu, seulement remis au point d'information utilisateur.",
        f"{SRV}/tests/single_sign_on.rs (the_id_token_is_held_to_its_signature_and_claims)"),
    "V9.2.3": rule("done", "See V10.5.4.", "Voir V10.5.4.", f"{DPL}/src/oidc/id_token.rs (tests::every_claim_is_held_as_spring_holds_it)"),
    "V9.2.4": rule("na", "Vectispire issues no self-contained token.", "Vectispire n'émet aucun jeton autoporteur."),

    # ------------------------------------------------------------------ V10 OAuth and OIDC
    "V10.1.1": rule("done",
        "The access and ID tokens never leave the server: the access token reaches the user-info endpoint and nothing else, and the browser receives only the one-minute hand-off cookie.",
        "Les jetons d'accès et d'identité ne quittent jamais le serveur : le jeton d'accès n'atteint que le point d'information utilisateur, et le navigateur ne reçoit que le cookie de relais d'une minute.",
        f"{SRV}/tests/single_sign_on.rs (a_prepared_account_signs_on_and_trades_its_handoff_once)"),
    "V10.1.2": rule("done",
        "An authorization request's state, nonce and PKCE verifier are held under the hash of a cookie only the callback's path receives, taken out by the first callback, ten minutes at most; another browser's callback, another state, a replay or a late one exchanges no code.",
        "L'état, le nonce et le vérificateur PKCE d'une demande d'autorisation sont gardés sous l'empreinte d'un cookie que seul le chemin du rappel reçoit, retirés par le premier rappel, dix minutes au plus ; le rappel d'un autre navigateur, un autre état, un rejeu ou un rappel tardif n'échange aucun code.",
        f"{SRV}/tests/single_sign_on.rs (a_callback_not_this_browsers_completes_nothing)"),
    "V10.2.1": rule("done",
        "PKCE `S256` on every authorization request — a 128-character verifier — besides the state.",
        "PKCE `S256` sur chaque demande d'autorisation — un vérificateur de 128 caractères — en plus de l'état.",
        f"{SRV}/tests/single_sign_on.rs (a_prepared_account_signs_on_and_trades_its_handoff_once), {CRY}/src/oidc.rs (tests::the_pkce_challenge_is_rfc_7636s)"),
    "V10.2.2": rule("na",
        "One authorization server per installation (`VECTISPIRE_OIDC_ISSUER`): no mix-up is possible.",
        "Un seul serveur d'autorisation par installation (`VECTISPIRE_OIDC_ISSUER`) : aucune confusion n'est possible."),
    "V10.3": rule("na",
        "Vectispire is no OAuth resource server: it accepts no access token, only its own sessions and keys.",
        "Vectispire n'est pas un serveur de ressources OAuth : il n'accepte aucun jeton d'accès, seulement ses propres sessions et clés."),
    "V10.4": rule("na",
        "Vectispire is no authorization server: the redirect URIs, codes, grants and refresh tokens are the provider's — the realm's configuration, the operator's. The redirect URI Vectispire sends is exact (`VECTISPIRE_PUBLIC_URL`).",
        "Vectispire n'est pas un serveur d'autorisation : les URI de redirection, codes, autorisations et jetons de rafraîchissement sont ceux du fournisseur — la configuration du royaume, celle de l'opérateur. L'URI de redirection qu'envoie Vectispire est exacte (`VECTISPIRE_PUBLIC_URL`)."),
    "V10.5.1": rule("done",
        "A 96-byte nonce per sign-on, its hash sent, the ID token's `nonce` required equal to it.",
        "Un nonce de 96 octets par connexion, son empreinte envoyée, le `nonce` du jeton d'identité exigé égal.",
        f"{DPL}/src/oidc/id_token.rs (tests::every_claim_is_held_as_spring_holds_it), {SRV}/tests/single_sign_on.rs (the_id_token_is_held_to_its_signature_and_claims)"),
    "V10.5.2": rule("done",
        "The account is found by the token's `sub`, bound once and never moved; a claim is read only to bind a first time, under the rules of V6.8.1 — "
        "a verified email by default, `preferred_username` only where the operator states the realm controls usernames.",
        "Le compte est trouvé par le `sub` du jeton, lié une fois et jamais déplacé ; une revendication n'est lue que pour une première liaison, selon les "
        "règles de V6.8.1 — une adresse vérifiée par défaut, `preferred_username` seulement si l'opérateur déclare que le royaume maîtrise les noms.",
        f"{SRV}/tests/single_sign_on.rs (a_prepared_account_signs_on_and_trades_its_handoff_once, by_default_only_a_verified_email_links_an_account)"),
    "V10.5.3": rule("done",
        "The discovery document must name exactly the configured issuer, and every ID token's `iss` must equal it.",
        "Le document de découverte doit nommer exactement l'émetteur configuré, et l'`iss` de chaque jeton d'identité lui être égal.",
        f"{SRV}/tests/single_sign_on.rs (the_provider_is_held_to_its_issuer_and_to_the_guard)"),
    "V10.5.4": rule("done",
        "`aud` must contain the client id, `azp` — required with several audiences — must be it.",
        "`aud` doit contenir l'identifiant du client, `azp` — exigé avec plusieurs audiences — doit être lui.",
        f"{DPL}/src/oidc/id_token.rs (tests::every_claim_is_held_as_spring_holds_it)"),
    "V10.5.5": rule("na",
        "No back-channel logout: signing out deletes the Vectispire session, which the provider never ends.",
        "Pas de déconnexion par canal arrière : se déconnecter supprime la session Vectispire, que le fournisseur ne termine jamais."),
    "V10.6": rule("na",
        "Vectispire is no OpenID Provider.",
        "Vectispire n'est pas un fournisseur OpenID."),
    "V10.7": rule("na",
        "Consent is the authorization server's to ask.",
        "Le consentement revient au serveur d'autorisation."),

    # ------------------------------------------------------------------ V11 Cryptography
    "V11.1.1": rule("done",
        "Rotation is supported (`ENCRYPTION_KEY` with `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS`, current tried first, the opening key reported; **only "
        "`ENCRYPTION_KEY` seals** — previous keys set without it open what they sealed, seal nothing (`encryption-key-missing`) and are never counted "
        "`current`, `Keyring`) and documented "
        "(`docs/*/KEY_ROTATION*`, written for Java and read the same here); a value opened under a previous key is re-sealed under the current one where Java re-seals it"
        " — a second factor at its next check, the document signing key at the next start — and otherwise when it is saved again, as in Java, which has no batch "
        "re-encryption either. Java's census is served (`GET /actuator/encryption`, an administrator's session): each of the fourteen stores' values counted per key, "
        "`rotationFinished` when none still needs a previous key, and the stores still depending on one named in the log at every start. Under Vault Transit "
        "custody a `vault:` value is opened by Vault, and a local `v2:` value is counted `previousKey` until it is re-sealed into Vault.",
        "La rotation est prise en charge (`ENCRYPTION_KEY` avec `VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS`, la clé courante d'abord, la clé qui a ouvert signalée ; "
        "**seule `ENCRYPTION_KEY` scelle** — des clés précédentes données sans elle ouvrent ce qu'elles ont scellé, ne scellent rien (`encryption-key-missing`) "
        "et ne sont jamais comptées `current`, `Keyring`) et "
        "documentée (`docs/*/KEY_ROTATION*`, écrit pour Java et valable ici) ; une valeur ouverte sous une clé précédente est rescellée sous la courante là où Java la "
        "rescelle — un second facteur à sa prochaine vérification, la clé de signature des documents au prochain démarrage — et sinon quand elle est enregistrée à "
        "nouveau, comme en Java, qui n'a pas non plus de rechiffrement par lots. Le recensement de Java est servi (`GET /actuator/encryption`, session "
        "d'administrateur) : les valeurs de chacun des quatorze magasins comptées par clé, `rotationFinished` quand aucune n'a plus besoin d'une clé précédente, et les "
        "magasins qui en dépendent encore nommés au journal à chaque démarrage. Sous la garde de Vault Transit, une valeur `vault:` est ouverte par Vault, et une valeur locale `v2:` est "
        "comptée `previousKey` jusqu'à ce qu'elle soit rescellée dans Vault.",
        f"{CRY}/src/cipher.rs (tests::rotation_reports_which_key_opened), {CRY}/src/keyring.rs (tests::a_previous_key_never_seals_nor_reads_as_current), "
        f"{SRV}/src/config.rs (tests::a_previous_key_is_never_the_sealing_one), {SRV}/tests/credentials.rs (previous_keys_alone_open_but_never_seal), "
        f"{SRV}/tests/deployment_controls.rs (the_census_lists_every_store_and_a_rotation_in_progress)"),
    "V11.1.2": rule("done", "The annex \"Cryptographic inventory\".", "L'annexe « Inventaire cryptographique »."),
    "V11.2.1": rule("done", "RustCrypto implementations (`aes-gcm`, `argon2`, `scrypt`, `sha2`, `hmac`, `p256`), no hand-written primitive.", "Implémentations RustCrypto (`aes-gcm`, `argon2`, `scrypt`, `sha2`, `hmac`, `p256`), aucune primitive écrite à la main."),
    "V11.2.2": rule("done", "Ciphertexts carry a version (`v2:`), password hashes their algorithm and parameters (PHC); `needs_rehash` upgrades a hash at the next sign-in.", "Les chiffrés portent une version (`v2:`), les empreintes de mot de passe leur algorithme et leurs paramètres (PHC) ; `needs_rehash` met une empreinte à niveau à la connexion suivante.", f"{CRY}/src/password.rs (round_trip_and_the_java_shape)"),
    "V11.2.3": rule("done", "AES-256, SHA-256, HMAC-SHA256, 256-bit tokens: at least 128 bits of security everywhere.", "AES-256, SHA-256, HMAC-SHA256, jetons de 256 bits : au moins 128 bits de sécurité partout."),
    "V11.3.1": rule("done", "No ECB, no padding scheme: GCM only.", "Ni ECB ni bourrage : GCM uniquement.", f"{CRY}/src/cipher.rs"),
    "V11.3.2": rule("done", "AES-256-GCM, 96-bit random nonce, 128-bit tag.", "AES-256-GCM, nonce aléatoire de 96 bits, étiquette de 128 bits.", f"{CRY}/src/cipher.rs (tests::opens_what_the_jvm_sealed)"),
    "V11.3.3": rule("done", "Authenticated encryption, with the row as associated data: a ciphertext moved to another row does not open. An HTTPS token's associated data names its host too: a row whose host was rewritten opens nothing, so the token is never sent anywhere but where it was issued for (decision 0022, amended).", "Chiffrement authentifié, avec la ligne comme donnée associée : un chiffré déplacé dans une autre ligne ne s'ouvre pas. La donnée associée d'un jeton HTTPS nomme aussi son hôte : une ligne dont l'hôte a été réécrit n'ouvre rien, si bien que le jeton n'est jamais envoyé ailleurs que là pour où il a été émis (décision 0022, amendée).", f"{CRY}/src/cipher.rs (tests::a_ciphertext_moved_to_another_row_does_not_open, tests::a_token_whose_host_was_rewritten_does_not_open, tests::credentials_are_sealed_as_the_jvm_seals_them), {SRV}/tests/key_rotation.rs (a_token_sealed_before_its_host_was_bound_is_carried_over_by_the_pass_asked_to), {SRV}/tests/credentials.rs (a_deployment_key_is_sealed_for_its_row_and_never_answered, the_list_says_which_key_opens_each_secret_and_pages)"),
    "V11.4.1": rule("done", "SHA-256 and HMAC-SHA256 for integrity and MACs (no MD5; SHA-1 only where RFC 6238 TOTP or HIBP offline lookup requires it).", "SHA-256 et HMAC-SHA256 pour l'intégrité et les MAC (ni MD5 ; SHA-1 uniquement là où RFC 6238 TOTP ou la recherche HIBP hors ligne l'exige).", f"{KRN}/src/digest.rs (known_vectors)"),
    "V11.4.2": rule("done", "Argon2id, 19 MiB, 2 passes, 1 lane — OWASP's parameters.", "Argon2id, 19 Mio, 2 passes, 1 voie — les paramètres de l'OWASP.", f"{CRY}/src/password.rs (tests::todays_cost_needs_no_rehash)"),
    "V11.4.3": rule("done", "The audit chain and fingerprints use SHA-256.", "La chaîne d'audit et les empreintes utilisent SHA-256.", f"{DOM}/tests/regression.rs"),
    "V11.4.4": rule("done", "A passphrase key is stretched with scrypt (N=2¹⁵, r=8, p=1) after NFKC normalisation; a passphrase under 20 characters or a template placeholder stops the start.", "Une clé en phrase de passe est étirée par scrypt (N=2¹⁵, r=8, p=1) après normalisation NFKC ; une phrase de moins de 20 caractères ou un texte de gabarit arrête le démarrage.", f"{CRY}/src/key.rs (placeholders_and_short_passphrases_are_refused_as_current, a_passphrase_is_stretched_deterministically), {SRV}/src/config.rs (tests::a_placeholder_key_stops_the_start)"),
    "V11.5.1": rule("done", "Every secret value comes from the OS CSPRNG (`getrandom::fill` / `getrandom::SysRng`).", "Chaque valeur secrète provient du générateur cryptographique du système (`getrandom::fill` / `getrandom::SysRng`).", f"{CRY}/src/token.rs"),
    "V11.6.1": rule("done",
        "Ed25519, X25519 and ECDSA P-256 (`ed25519-dalek` 3, `x25519-dalek` 3, over `curve25519-dalek` 5.1; `p256` 0.14). Ed25519 for the agent's report attestation and for the announcement of its sealing key, each signed message domain-separated and bound to the scan or to the agent and generation; X25519 with HKDF-SHA256 and AES-256-GCM to seal a delegated credential for the agent's verified key, a low-order point refused. Bytes identical to the JVM's. ECDSA P-256 over SHA-256 for the documents Vectispire signs (the project export, a scan's evidence bundle, a checklist's package, DSSE envelopes) — cosign's and the JVM's `SHA256withECDSA`, deterministic (RFC 6979); each side verifies what the other signed, the key id and public PEM byte for byte; a report plugin's document is packaged with its provenance in a DSSE envelope that cosign verifies. No RSA signing; RSA public-key verification only for OIDC ID tokens and RFC 3161 timestamps.",
        "Ed25519, X25519 et ECDSA P-256 (`ed25519-dalek` 3, `x25519-dalek` 3, sur `curve25519-dalek` 5.1 ; `p256` 0.14). Ed25519 pour l'attestation des rapports de l'agent et pour l'annonce de sa clé de scellement, chaque message signé séparé par contexte et lié au scan ou à l'agent et sa génération ; X25519 avec HKDF-SHA256 et AES-256-GCM pour sceller un identifiant délégué pour la clé vérifiée de l'agent, un point d'ordre faible refusé. Octets identiques à ceux de la JVM. ECDSA P-256 sur SHA-256 pour les documents que Vectispire signe (l'export de projet, le paquet de preuves d'un scan, le paquet d'une checklist, les enveloppes DSSE) — le `SHA256withECDSA` de cosign et de la JVM, déterministe (RFC 6979) ; chaque côté vérifie ce que l'autre a signé, l'identifiant de clé et le PEM public octet pour octet ; le document d'un plugin de rapport est empaqueté avec sa provenance dans une enveloppe DSSE que cosign vérifie. Pas de signature RSA ; vérification de clé publique RSA uniquement pour les jetons d'identité OIDC et les horodatages RFC 3161.",
        f"{CRY}/src/attestation.rs, {CRY}/src/sealing.rs (seals_the_bytes_the_jvm_seals_and_opens_them, open_refuses_low_order_ephemeral_public_key), {AGT}/tests/regression_wire.rs (a_result_and_a_failure_report_are_signed_as_the_jvm_signs_them), {HTTP} (a_pinned_agent_s_failure_report_must_be_signed, a_delegated_agent_is_handed_a_credential_only_sealed_for_its_verified_key), {CRY}/tests/regression_cosign.rs (every_jvm_signature_verifies_here_and_only_over_its_payload, the_jvm_verified_these_rust_signatures), {SRV}/tests/signing.rs (a_rotated_key_is_retired_not_forgotten_and_a_revoked_one_verifies_nothing), "
        f"{DOM}/tests/regression_report.rs (a_keyless_signer_s_statement_envelope_and_entries_are_java_s), "
        f"{SCN}/tests/docker.rs (a_produced_report_s_package_verifies_with_cosign)"),

    # ------------------------------------------------------------------ V12 Secure Communication
    "V12.1": rule("deviation",
        "TLS is terminated by the proxy in front of the control plane, as for Java; the control plane listens in plain HTTP behind it. The proxy's configuration (TLS 1.2+, cipher suites) is the deployment's.",
        "TLS est terminé par le proxy placé devant le plan de contrôle, comme pour Java ; le plan de contrôle écoute en HTTP derrière lui. La configuration du proxy (TLS 1.2+, suites) relève du déploiement."),
    "V12.1.3": rule("na", "No mutual TLS.", "Pas de TLS mutuel."),
    "V12.2": rule("deviation", "See V12.1: the public certificate is the proxy's.", "Voir V12.1 : le certificat public est celui du proxy."),
    "V12.3.1": rule("partial",
        "The agent speaks HTTPS through rustls, with certificate validation and no redirect; plain HTTP to the control plane is accepted only on this machine's loopback "
        "(`localhost`, pinned to 127.0.0.1 and ::1 rather than resolved, `127.0.0.0/8`, `[::1]`) and never through a proxy, and any other `http://` stops the agent "
        "at start, naming the variable and the remedy (`https://`, `VECTISPIRE_TLS_CA_BUNDLE` for a private CA). The database connection's TLS "
        "options — the JDBC driver's and sqlx's — are translated, any other URL option stops the start, `VECTISPIRE_DB_SSL_MODE` and "
        "`VECTISPIRE_DB_SSL_ROOT_CERT` say it beside the URL, and with nothing said TLS is **required** for a host that is not loopback or a one-label "
        "(container) name; a loopback or container database keeps TLS when offered. The mail relay is spoken to over STARTTLS, required by default — a relay not offering it fails the send rather "
        "than receiving the message in clear — and a password is never sent without it (the start stops). A forge connection is HTTPS only, and a repository is cloned over HTTPS or SSH — `git://`, "
        "neither authenticated nor encrypted, is refused unless it names loopback, at entry and before a task is handed out; the other outbound "
        "destinations (notification webhooks, trackers, the SIEM webhook, the model endpoints) use the scheme the administrator gave, `http` included, and a syslog "
        "collector is reached over UDP or TCP in clear unless TLS is chosen. The identity provider and the control plane as the agent sees it may "
        "sit behind a private CA (`VECTISPIRE_OIDC_CA`, `VECTISPIRE_TLS_CA_BUNDLE`), trusted for them alone (V12.3.4).",
        "L'agent parle HTTPS via rustls, avec validation des certificats et sans redirection ; HTTP en clair vers le plan de contrôle n'est accepté que sur la boucle "
        "locale de la machine (`localhost`, fixé à 127.0.0.1 et ::1 plutôt que résolu, `127.0.0.0/8`, `[::1]`) et jamais par un proxy, et tout autre `http://` arrête "
        "l'agent au démarrage en nommant la variable et le remède (`https://`, `VECTISPIRE_TLS_CA_BUNDLE` pour une AC privée). Les options "
        "TLS de la connexion à la base — celles du pilote JDBC et de sqlx — sont traduites, toute autre option d'URL arrête le démarrage, "
        "`VECTISPIRE_DB_SSL_MODE` et `VECTISPIRE_DB_SSL_ROOT_CERT` le disent à côté de l'URL, et quand rien n'est dit TLS est **exigé** pour un hôte qui "
        "n'est ni local ni un nom à un seul label (conteneur) ; une base locale ou en conteneur garde TLS quand il est offert. Le relais de courriel est joint en STARTTLS, exigé par défaut — un relais qui ne l'offre pas fait échouer "
        "l'envoi plutôt que de recevoir le message en clair —, et aucun mot de passe n'est envoyé sans lui (le démarrage s'arrête). Une connexion à une forge est en "
        "HTTPS seulement, et un dépôt est cloné en HTTPS ou SSH — `git://`, ni authentifié ni chiffré, est refusé sauf vers la boucle locale, à la saisie "
        "et avant qu'une tâche soit confiée ; les autres destinations sortantes (webhooks de notification, gestionnaires de tickets, webhook SIEM, points d'accès des modèles) utilisent le "
        "schéma que l'administrateur a donné, `http` compris, et un collecteur syslog est joint en UDP ou TCP en clair sauf si TLS est choisi. "
        "Le fournisseur d'identité et le plan de contrôle vu de l'agent peuvent être derrière une AC privée (`VECTISPIRE_OIDC_CA`, "
        "`VECTISPIRE_TLS_CA_BUNDLE`), reconnue pour eux seuls (V12.3.4).",
        f"{AGT}/src/protocol.rs, {AGT}/tests/tls_link.rs (the_control_plane_is_reached_through_its_pinned_ca_alone), "
        f"{AGT}/src/config/control_plane.rs (plain_http_is_accepted_to_this_machine, plain_http_to_any_other_host_is_refused_naming_it, the_host_is_the_parser_s_not_a_prefix), "
        f"{AGT}/tests/start.rs (plain_http_to_another_host_stops_the_agent_with_the_remedy, plain_http_to_localhost_goes_straight_to_this_machine), "
        f"{SRV}/tests/single_sign_on.rs (a_realm_behind_a_private_ca_is_reached_through_its_pinned_ca_alone), {SRV}/tests/mail_send.rs (the_public_roots_do_not_vouch_for_a_private_relay_and_no_password_is_sent), "
        f"{SRV}/src/database_url.rs (tests::the_jdbc_tls_options_are_translated, tests::a_remote_database_requires_tls_unless_told_otherwise), "
        f"{CON}/src/repository_url.rs (tests::refuses_everything_else, tests::git_over_loopback_is_accepted)"),
    "V12.3.2": rule("partial",
        "rustls validates every HTTPS server certificate and nothing turns that off. The database's is validated once its authority is given "
        "(`VECTISPIRE_DB_SSL_ROOT_CERT` alone implies `verify-identity`) or `VECTISPIRE_DB_SSL_MODE` asks for it; otherwise the connection is encrypted "
        "without checking the certificate, and every start says so at warning level unless the database is on this machine.",
        "rustls valide chaque certificat serveur HTTPS et rien ne désactive cette validation. Celui de la base est validé dès que son autorité est donnée "
        "(`VECTISPIRE_DB_SSL_ROOT_CERT` seul implique `verify-identity`) ou que `VECTISPIRE_DB_SSL_MODE` le demande ; sinon la connexion est chiffrée "
        "sans vérifier le certificat, et chaque démarrage le signale en avertissement, sauf si la base est sur la même machine.",
        f"{AGT}/src/protocol.rs, {SRV}/src/database_url.rs (a_root_certificate_given_verifies_the_server)"),
    "V12.3.3": rule("partial",
        "See V12.3.1: the agent's link and the identity provider are HTTPS validated by rustls (a private CA through `VECTISPIRE_TLS_CA_BUNDLE`, "
        "`VECTISPIRE_OIDC_CA`) — the agent's in plain HTTP only on this machine's loopback, any other `http://` stopping its start; the database is reached over TLS by default when it is not local, verified against its authority once "
        "`VECTISPIRE_DB_SSL_ROOT_CERT` names it (or `VECTISPIRE_DB_SSL_MODE=verify-identity`) — only encrypted, without that and said at every start, and in clear for a loopback or container database that offers no TLS; the "
        "outbound destinations an administrator configured may still be `http`.",
        "Voir V12.3.1 : le lien de l'agent et le fournisseur d'identité sont en HTTPS validé par rustls (une AC privée par `VECTISPIRE_TLS_CA_BUNDLE`, "
        "`VECTISPIRE_OIDC_CA`) — celui de l'agent en HTTP clair seulement sur la boucle locale de la machine, tout autre `http://` arrêtant son démarrage ; la base est jointe en TLS par défaut quand elle n'est pas locale, vérifiée contre son autorité dès que "
        "`VECTISPIRE_DB_SSL_ROOT_CERT` la nomme (ou `VECTISPIRE_DB_SSL_MODE=verify-identity`) — seulement chiffrée sans cela, ce que chaque démarrage signale, et en clair pour une base locale ou en conteneur qui n'offre pas TLS ; "
        "les destinations sortantes qu'un administrateur a configurées peuvent encore être en `http`.",
        f"{AGT}/tests/tls_link.rs (the_control_plane_is_reached_through_its_pinned_ca_alone), "
        f"{SRV}/tests/single_sign_on.rs (a_realm_behind_a_private_ca_is_reached_through_its_pinned_ca_alone)"),
    "V12.3.4": rule("done",
        "A private CA is trusted for one destination alone, in place of the public roots: a tracker's, a forge connection's, the SIEM collector's, the mail "
        "relay's, the identity provider's (`VECTISPIRE_OIDC_CA`) and, on the agent, the control plane's (`VECTISPIRE_TLS_CA_BUNDLE`) — `PinnedCa`: CA "
        "certificates only, current at every use, the name still verified; a bundle that is not one is refused at the start in its words.",
        "Une AC privée n'est reconnue que pour une destination, à la place des racines publiques : celle d'un gestionnaire de tickets, d'une connexion à une "
        "forge, du collecteur SIEM, du relais de courriel, du fournisseur d'identité (`VECTISPIRE_OIDC_CA`) et, sur l'agent, du plan de contrôle "
        "(`VECTISPIRE_TLS_CA_BUNDLE`) — `PinnedCa` : certificats d'AC seulement, valides à chaque usage, le nom toujours vérifié ; un lot qui n'en est pas "
        "est refusé au démarrage, dans ses mots.",
        f"{SRV}/tests/single_sign_on.rs (a_realm_behind_a_private_ca_is_reached_through_its_pinned_ca_alone, "
        "the_provider_s_ca_is_read_at_the_start_and_refused_in_its_words), "
        f"{AGT}/tests/tls_link.rs (the_control_plane_is_reached_through_its_pinned_ca_alone, the_bundle_is_read_at_the_start_and_refused_in_its_words), "
        f"{SRV}/tests/forges.rs (a_pinned_ca_is_the_only_authority_a_connection_is_presented_through), "
        f"{SRV}/tests/change_reviews.rs (without_the_connection_s_pinned_ca_the_forge_is_not_reached), {SRV}/tests/trackers.rs (a_pinned_tracker_ca_is_the_only_authority_its_calls_trust), {SRV}/tests/siem.rs (the_connection_test_reaches_a_collector_its_pinned_ca_vouches_for_and_only_then), {SRV}/tests/mail_send.rs (the_public_roots_do_not_vouch_for_a_private_relay_and_no_password_is_sent), {DOM}/tests/regression_pinned_ca.rs (every_bundle_reads_as_the_jvm_read_it)"),


    # ------------------------------------------------------------------ V13 Configuration
    "V13.1.1": rule("done", "The annex \"Communications\".", "L'annexe « Communications »."),
    "V13.2.1": rule("done",
        "The agent authenticates to the control plane with its own integration key (scope `agent`, Argon2id, expiry, a disabled agent refused); a session or a key without the scope opens no agent route. A pinned agent's reports are also signed (Ed25519).",
        "L'agent s'authentifie auprès du plan de contrôle par sa propre clé d'intégration (portée `agent`, Argon2id, expiration, agent désactivé refusé) ; ni une session ni une clé sans la portée n'ouvrent une route d'agent. Les rapports d'un agent dont la clé est épinglée sont en outre signés (Ed25519).",
        f"{HTTP} (the_agent_protocol_answers_only_an_enabled_agent, a_pinned_agent_s_failure_report_must_be_signed)"),
    "V13.2.2": rule("done",
        "**The database**: two accounts, written down with their grants for MySQL and PostgreSQL (`docs/*/SWITCH_TO_RUST*`, \"Database accounts and their "
        "privileges\"): the application's reads and writes rows only — `select`, `insert`, `update`, `delete`, `usage` on PostgreSQL's sequences, nothing on the "
        "schema or the server — since every `create` and `alter` is a migration's and the named locks need no privilege; the schema's owner, used to migrate, "
        "adds `create`, `alter`, `index`, `references` (and `drop` for a later migration); `vectispire migrate` reads the Java database with `select` "
        "(and `references` on PostgreSQL, whose `information_schema` hides a table's keys from an account holding only `select`). Exercised on MySQL 9.4 and "
        "PostgreSQL 17.6: the application's account starts on a migrated database, signs in, writes and verifies the audit chain, and is refused at start on "
        "an empty one; a new version started under it writes nothing and the owner's start then migrates (`migrate::apply_pending` records a MySQL script "
        "failed only once a statement took effect). **The Helm chart** renders the two: `vectispire upgrade-schema` in an init container under `database.owner`, "
        "whose password is mounted there alone, the control plane under `database.user`; one account needs `database.acknowledgeSingleAccount` "
        "(`scripts/check-chart.sh`, CI's `chart` job). `docker-compose.yml` still uses a single MySQL account (`MYSQL_USER`) for simplicity in local/single-host deployments. **The agent** holds an integration key of the `agent` scope, admitted on the agent protocol alone, "
        "and no way to the database; on Kubernetes it acts under the chart's namespaced Role (pods, `pods/exec`, `pods/log`). The Docker executor needs the "
        "daemon's socket, which has no narrower grant: run it on the agent's own host, or use the Kubernetes executor.",
        "**La base** : deux comptes, écrits avec leurs droits pour MySQL et PostgreSQL (`docs/*/SWITCH_TO_RUST*`, « Comptes de base de données et leurs "
        "privilèges ») : celui de l'application ne fait que lire et écrire des lignes — `select`, `insert`, `update`, `delete`, `usage` sur les séquences de "
        "PostgreSQL, rien sur le schéma ni sur le serveur — puisque chaque `create` et `alter` appartient à une migration et que les verrous nommés ne demandent "
        "aucun privilège ; le propriétaire du schéma, qui migre, y ajoute `create`, `alter`, `index`, `references` (et `drop` pour une migration future) ; "
        "`vectispire migrate` lit la base Java avec `select` (et `references` sur PostgreSQL, dont l'`information_schema` cache les clés d'une table à un "
        "compte qui n'a que `select`). Exercé sur MySQL 9.4 et PostgreSQL 17.6 : le compte de l'application démarre sur une base migrée, se connecte, écrit "
        "et vérifie la chaîne d'audit, et il est refusé au démarrage sur une base vide ; une nouvelle version démarrée sous lui n'écrit rien et le démarrage du "
        "propriétaire migre ensuite (`migrate::apply_pending` n'enregistre un script MySQL en échec qu'une fois qu'une instruction a pris effet). **Le chart Helm** "
        "rend les deux : `vectispire upgrade-schema` dans un conteneur d'initialisation sous `database.owner`, dont le mot de passe n'est monté que là, le plan de "
        "contrôle sous `database.user` ; un compte unique demande `database.acknowledgeSingleAccount` (`scripts/check-chart.sh`, job `chart` de la CI). **L'agent** "
        "tient une clé d'intégration de portée `agent`, admise sur le seul protocole des agents, et aucun chemin vers la base ; sur Kubernetes il agit sous le "
        "Role à espace de noms de la charte (pods, `pods/exec`, `pods/log`). L'exécuteur Docker a besoin du socket du démon, qui n'a pas de droit plus étroit : "
        "faites-le tourner sur l'hôte propre de l'agent, ou utilisez l'exécuteur Kubernetes.",
        f"{DB} (a_migration_refused_before_any_effect_is_retried), "
        f"{SRV}/tests/ci_api.rs (an_agent_key_is_kept_on_the_agent_routes), {AGT}/tests/isolation.rs (no_database_crate_is_in_the_agents_graph)"),
    "V13.2.3": rule("done", "No default credential: the database password, the encryption key and the first account all come from the operator.", "Aucun identifiant par défaut : le mot de passe de la base, la clé de chiffrement et le premier compte viennent tous de l'opérateur."),
    "V13.2.4": rule("partial",
        "Repositories are cloned only from the hosts `VECTISPIRE_GIT_ALLOWED_HOSTS` lists (every host when blank, Java's default), never from Vectispire's own endpoints whatever it lists; the guard of V1.3.6 holds the rest. A repository's URL is checked against it when it is filed or changed (with the clone's URL rules and the refusal of a credential in the URL), and the agent claim and the built-in worker ask it again before every repository task — one task builder for both; the trackers and the forge connections call through the same guard at every request (`pinned::OutboundHttp`), under the tracker setting's policy or the connection's internal-network statement, and a forge's next page is held to the connection's origin and API root before its credential is attached; a reference typed by a person or read from a tracker's answer is held to the tracker's grammar before it becomes a path segment. The model endpoints (Ollama, an OpenAI-compatible API) are called through the same door at every call, internal required unless a person acknowledged a public endpoint, the URL refused when it carries a query or a fragment — and what is sent is findings, never source code. "
        "Partial because only the clone hosts are an allowlist: every other destination is the one URL an administrator configured, held to the guard's refusals and private-or-public policy rather than to a list of permitted hosts — a list of permitted destinations, if one is wanted, is the deployment's egress firewall.",
        "Les dépôts ne sont clonés que depuis les hôtes listés par `VECTISPIRE_GIT_ALLOWED_HOSTS` (tous si vide, le défaut Java), jamais depuis les points de Vectispire lui-même quoi qu'elle liste ; la garde de V1.3.6 tient le reste. L'URL d'un dépôt y est confrontée quand il est déclaré ou modifié (avec les règles d'URL du clonage et le refus d'un identifiant dans l'URL), et la réclamation d'un agent comme l'exécuteur intégré l'interrogent de nouveau avant chaque tâche de dépôt — un seul constructeur de tâche pour les deux ; les gestionnaires de tickets et les connexions aux forges appellent par la même garde à chaque requête (`pinned::OutboundHttp`), sous la politique du réglage du gestionnaire ou la déclaration de réseau interne de la connexion, et la page suivante d'une forge est tenue à l'origine et à la racine d'API de la connexion avant que son identifiant n'y soit joint ; une référence saisie par une personne ou lue dans une réponse du gestionnaire est tenue à la grammaire de celui-ci avant de devenir un segment de chemin. Les points d'accès des modèles (Ollama, une API compatible OpenAI) sont appelés par la même porte à chaque appel, réseau interne exigé sauf si une personne a reconnu un point public, l'URL refusée si elle porte une requête ou un fragment — et ce qui est envoyé, ce sont des constats, jamais du code source. "
        "Partielle parce que seuls les hôtes de clonage forment une liste d'autorisation : toute autre destination est l'URL qu'un administrateur a configurée, tenue aux refus de la garde et à sa politique privée ou publique plutôt qu'à une liste d'hôtes permis — une liste de destinations permises, si on la veut, relève du pare-feu sortant du déploiement.",
        f"{SRV}/src/egress/outbound.rs (a_clone_is_refused_the_reserved_endpoints, the_list_refuses_with_the_url_redacted), {SRV}/src/config.rs (the_reserved_endpoints_are_read_from_the_deployment), {HTTP} (a_clone_the_outbound_guard_refuses_fails_at_the_claim), {SRV}/tests/targets.rs (the_host_list_and_vectispire_s_own_endpoints_are_refused_on_entry, each_refusal_is_a_400_in_words_and_writes_nothing), {SRV}/tests/forges.rs (a_next_page_elsewhere_is_never_followed_and_is_recorded), {SRV}/tests/trackers.rs (a_person_attaches_a_reference_the_tracker_issues), {SRV}/tests/owasp.rs (a_model_that_fails_or_an_endpoint_the_guard_refuses_leaves_a_failed_report, the_model_is_shown_the_findings_and_nothing_else_and_its_report_is_linked)"),
    "V13.2.5": rule("partial", "See V13.2.4.", "Voir V13.2.4."),
    "V13.3.1": rule("done",
        "Secrets are read from files (`/run/secrets/<NAME>`, `<NAME>_FILE`) so a secrets manager can provide them. With `VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`, "
        "HashiCorp Vault's Transit engine holds the key that seals every stored secret (Java's `VaultKmsProvider`, `kms`): a derived key, the row's context sent "
        "with each value, the key read at start. An unreachable Vault, a refused token or a missing key stops the start. A Vault that stops answering seals "
        "nothing (503) and opens nothing, and there is never a local fallback. The token is in no sentence or log line, and Vault is reached through the "
        "outbound door with an optional pinned CA. Proven against a real Vault (`scripts/test-vault.sh`, CI job `vault`).",
        "Les secrets sont lus depuis des fichiers (`/run/secrets/<NOM>`, `<NOM>_FILE`) pour qu'un gestionnaire de secrets les fournisse. Avec "
        "`VECTISPIRE_ENCRYPTION_KMS_TYPE=vault`, le moteur Transit de HashiCorp Vault détient la clé qui scelle chaque secret stocké (`VaultKmsProvider` de Java, "
        "`kms`) : une clé dérivée, le contexte de la ligne envoyé avec chaque valeur, la clé lue au démarrage. Un Vault injoignable, un jeton refusé ou une clé "
        "absente arrête le démarrage. Un Vault qui cesse de répondre ne scelle rien (503) et n'ouvre rien, et il n'y a jamais de repli local. Le jeton "
        "n'apparaît dans aucune phrase ni ligne de journal, et Vault est joint par la porte sortante avec une AC épinglée facultative. Prouvé contre un Vault "
        "réel (`scripts/test-vault.sh`, job CI `vault`).",
        f"{SRV}/src/config.rs (tests::jdbc_urls_and_secret_files, tests::vaults_settings_are_read_and_refused_at_start), "
        f"{SRV}/tests/vault.rs (a_refused_token_is_never_quoted_and_seals_nothing, an_unreachable_vault_stops_the_start)"),
    "V13.3.2": rule("done", "The agent cannot read the database or `ENCRYPTION_KEY`: no database crate is in its build graph, nor in that of `vectispire-scanning`, the executors and scanners it runs (decision 0003) — both graphs read by a test, and `deny.toml` refusing storage and the drivers to any crate but their own. What it holds — its key, its result-signing seed, a credential it opened — is a `Secret` — the domain's, the one type every crate uses —, wiped from memory when dropped and printed as `<redacted>`; its sealing pair is made at every start and never written; a failure's reason is scrubbed of all of them by value before it leaves. A deployment key is written 0600 in a 0700 directory outside the workspace the scanners mount, read before any network, and removed with the clone; an HTTPS token reaches git only in its environment, as a header git scopes to the token's own host — a URL naming another host refused before the network; registry credentials are written 0600 for one container and erased with it, and redacted from what the tool printed.", "L'agent ne peut lire ni la base ni `ENCRYPTION_KEY` : aucune crate de base de données n'est dans son graphe de compilation, ni dans celui de `vectispire-scanning`, les exécuteurs et scanners qu'il fait tourner (décision 0003) — les deux graphes lus par un test, et `deny.toml` refusant le stockage et les pilotes à toute crate autre que la leur. Ce qu'il détient — sa clé, sa graine de signature des résultats, un identifiant qu'il a ouvert — est un `Secret` — celui du domaine, le seul type de toutes les crates —, effacé de la mémoire à sa libération et affiché `<redacted>` ; sa paire de scellement est créée à chaque démarrage et jamais écrite ; la raison d'un échec est expurgée de chacun d'eux, par valeur, avant de partir. Une clé de déploiement est écrite en 0600 dans un répertoire 0700 hors de l'espace de travail que montent les scanners, lue avant tout réseau, et supprimée avec le clonage ; un jeton HTTPS n'atteint git que dans son environnement, en en-tête que git restreint à l'hôte du jeton — une URL désignant un autre hôte refusée avant le réseau ; les identifiants de registre sont écrits en 0600 pour un conteneur et effacés avec lui, et expurgés de ce que l'outil a affiché.", f"{SCN}/src/clone.rs (tests::a_url_and_a_token_are_refused_before_the_network), {SCN}/src/docker/credentials.rs (tests::credentials_are_read_written_alone_and_redacted), {AGT}/tests/isolation.rs (no_database_crate_is_in_the_agents_graph), deny.toml, {KRN}/src/secret.rs (tests::a_secret_is_never_printed_and_is_a_plain_string_on_the_wire), {AGT}/tests/protocol.rs (a_failed_run_is_reported_signed_scrubbed_and_with_its_kind_and_no_result_is_posted)"),
    "V13.4.1": rule("done", "The binary embeds no source tree; the interface directory holds the build output only.", "Le binaire n'embarque aucune arborescence source ; le répertoire de l'interface ne contient que le résultat de la compilation."),
    "V13.4.2": rule("done", "No debug route or mode; errors never carry a trace.", "Aucune route ni mode de débogage ; les erreurs ne portent jamais de trace.", f"{SRV}/src/http/error.rs"),
    "V13.4.3": rule("done", "`ServeDir` lists no directory.", "`ServeDir` ne liste aucun répertoire."),
    "V13.4.4": rule("done", "TRACE is routed nowhere: 405 on an existing route, the 404 problem elsewhere.", "TRACE n'est routé nulle part : 405 sur une route existante, le problème 404 ailleurs.", f"{HTTP} (trace_is_refused_and_a_repeated_parameter_too)"),
    "V13.4.5": rule("done", "Only `/actuator/health` (plus `/liveness` and `/readiness`) is anonymous, answering `UP` or `DOWN`; `/actuator/encryption` (counts per key, never a value) answers an administrator's session only, as Java's `ActuatorAccess`; `/actuator/prometheus` is served solely to a valid `VECTISPIRE_METRICS_SCRAPE_TOKEN` bearer (never a session, API key, or agent key, answering 401 otherwise); and `/v3/api-docs` is served to signed-in accounts only (`AnyAccount`, never anonymously, 404 to confined `AUDIT_READER`).", "Seul `/actuator/health` (ainsi que `/liveness` et `/readiness`) est anonyme, et répond `UP` ou `DOWN` ; `/actuator/encryption` (des comptes par clé, jamais une valeur) ne répond qu'à une session d'administrateur, comme `ActuatorAccess` en Java ; `/actuator/prometheus` n'est servi qu'au porteur d'un `VECTISPIRE_METRICS_SCRAPE_TOKEN` valide (jamais à une session, clé d'API ni clé d'agent, 401 sinon) ; et `/v3/api-docs` n'est servi qu'aux comptes connectés (`AnyAccount`, jamais anonymement, 404 pour un `AUDIT_READER` confiné).", f"{HTTP} (every_route_refuses_the_anonymous_unless_listed, the_api_contract_is_served_to_a_signed_in_account_only, saturated_the_instance_sheds_at_once_and_a_waiting_agent_does_not_count), {SRV}/src/http/metrics.rs (tests::only_the_configured_token_as_a_bearer_is_admitted), {SRV}/tests/deployment_controls.rs (the_census_lists_every_store_and_a_rotation_in_progress)"),
    # ------------------------------------------------------------------ V14 Data Protection
    "V14.1.1": rule("done", "The annex \"Sensitive data\".", "L'annexe « Données sensibles »."),
    "V14.1.2": rule("done", "The annex \"Sensitive data\" states each class's protection.", "L'annexe « Données sensibles » énonce la protection de chaque classe."),
    "V14.2.1": rule("done", "Credentials travel in the body (sign-in, password change) or the `Authorization` header; no token is ever in a URL.", "Les identifiants voyagent dans le corps (connexion, changement de mot de passe) ou l'en-tête `Authorization` ; aucun jeton n'est jamais dans une URL.", f"{UI}/src/api.rs"),
    "V14.2.2": rule("done", "Every API, SCIM, actuator and `/v3/api-docs` response carries `Cache-Control: no-cache, no-store, max-age=0, must-revalidate` (`/api/`, `/scim/`, `/actuator/`, `/v3/api-docs`); the interface's files are cached by their own routes, fingerprinted or revalidated.", "Chaque réponse de l'API, de SCIM, de l'actuator et de `/v3/api-docs` porte `Cache-Control: no-cache, no-store, max-age=0, must-revalidate` (`/api/`, `/scim/`, `/actuator/`, `/v3/api-docs`) ; les fichiers de l'interface sont mis en cache par leurs propres routes, empreintés ou revalidés.", f"{SRV}/src/http/headers.rs (scim_and_the_actuator_are_never_cached_and_the_interface_is_left_to_its_routes), {HTTP} (the_pipeline_wraps_the_router_the_binary_serves)"),
    "V14.2.3": rule("done", "No third-party script, tracker or font: the content security policy allows the application's own origin only.", "Aucun script, traceur ou police tiers : la politique de sécurité du contenu n'autorise que l'origine de l'application.", f"{SRV}/src/http/headers.rs"),
    "V14.2.4": rule("done",
        "Encryption, integrity and logging are in place as the annex \"Sensitive data\" states, and so is retention, hourly, on every instance (each write "
        "idempotent or conditional): the scans' raw payloads past both `retention_keep_per_target` and `retention_max_age_days` (Java's `ScanRetentionTask`; "
        "the summary, findings and issues stay), the gate's verdict register and the build SBOMs past `evidence_retention_days` (a thousand rows a statement, "
        "fifty statements a turn), the monthly compliance captures and the weekly OWASP record past the same window, the report runs' exports and documents "
        "(`reports::purge`), the outbox's delivered messages, the authentication tables' expired rows (sessions, second-factor challenges, sign-in attempts, "
        "rate windows, known clients), and the rows a deleted target left behind. Zero on the evidence dial keeps evidence for ever.",
        "Chiffrement, intégrité et journalisation sont en place comme l'annexe « Données sensibles » le dit, et la rétention aussi, toutes les heures, sur "
        "chaque instance (chaque écriture idempotente ou conditionnelle) : les charges brutes des scans au-delà de `retention_keep_per_target` et de "
        "`retention_max_age_days` à la fois (`ScanRetentionTask` de Java ; le résumé, les constats et les problèmes restent), le registre des verdicts du "
        "gate et les SBOM de build au-delà de `evidence_retention_days` (mille lignes par instruction, cinquante instructions par passage), les captures "
        "mensuelles de conformité et l'historique hebdomadaire OWASP au-delà de la même fenêtre, les exports et documents des rapports (`reports::purge`), "
        "les messages livrés de l'outbox, les lignes expirées des tables d'authentification (sessions, défis de second facteur, tentatives de connexion, "
        "fenêtres de limitation, clients connus), et les lignes qu'une cible supprimée a laissées. Zéro sur le réglage des preuves les garde pour toujours.",
        f"{SRV}/tests/housekeeping.rs (a_payload_goes_only_when_both_dials_let_it, evidence_past_its_window_goes_in_batches_and_zero_keeps_it, "
        "expired_authentication_rows_go_and_live_ones_stay, the_rows_of_a_deleted_target_are_swept_and_a_living_one_s_kept, "
        f"the_maintenance_the_binary_starts_does_the_housekeeping), {DOM}/tests/regression_maintenance.rs (the_payloads_dropped_are_the_jvms, "
        f"the_evidence_window_is_the_jvms), {SRV}/tests/owasp.rs (the_week_is_captured_per_target_and_read_back_combined), {SRV}/tests/posture.rs "
        f"(the_monthly_capture_is_written_once_per_month_and_read_back), {HTTP} (the_relay_retries_abandons_and_leaves_what_it_does_not_deliver)"),
    "V14.3.1": rule("done", "Signing out drops the session from the interface's memory and the screens with it; nothing was written to browser storage.", "La déconnexion retire la session de la mémoire de l'interface, et les écrans avec elle ; rien n'avait été écrit dans le stockage du navigateur.", f"{UI}/src/app.rs"),
    "V14.3.2": rule("done", "See V14.2.2.", "Voir V14.2.2.", f"{SRV}/src/http/headers.rs"),
    "V14.3.3": rule("done", "No `localStorage`, `sessionStorage`, IndexedDB or cookie holds a credential: the token lives in memory.", "Aucun `localStorage`, `sessionStorage`, IndexedDB ni cookie ne contient d'identifiant : le jeton vit en mémoire.", f"{UI}/src/session.rs"),

    # ------------------------------------------------------------------ V15 Secure Coding and Architecture
    "V15.1.1": rule("done",
        "`docs/en/DEPENDENCY_UPDATES.md` (and its French twin): from an advisory's publication, 7 days for a critical one, 30 for a high, 90 for a medium, 180 for a "
        "low; an advisory without a fix or an unmaintained crate accepted only by a written entry in `deny.toml`, read again within 90 days; dependencies moved at "
        "least once a quarter outside any advisory.",
        "`docs/fr/DEPENDENCY_UPDATES.fr.md` (et son jumeau anglais) : à partir de la publication d'un avis, 7 jours pour un critique, 30 pour un élevé, 90 pour un "
        "moyen, 180 pour un faible ; un avis sans correctif ou une crate non maintenue accepté seulement par une entrée écrite dans `deny.toml`, relue sous 90 jours ; "
        "les dépendances bougent au moins une fois par trimestre hors avis."),
    "V15.1.2": rule("done",
        "`Cargo.lock` pins every dependency, `cargo deny` refuses an unknown source, a yanked or unmaintained crate; `.github/workflows/rust.yml` builds a "
        "CycloneDX 1.5 SBOM of each binary that ships — the control plane and the agent for Linux, the interface for WebAssembly — with `cargo cyclonedx` at the "
        "version `security/tools.txt` pins, and fails on one that lists nothing. The tools that build the interface are pinned as well: dx and wasm-bindgen in "
        "`security/tools.txt`, binaryen's wasm-opt and esbuild by their digests, and dx forbidden to download anything (`NO_DOWNLOADS`). "
        "`.github/workflows/release-rust.yml` attaches the binary and container image CycloneDX SBOMs to each `v2.*` release, signed with cosign.",
        "`Cargo.lock` épingle chaque dépendance, `cargo deny` refuse une source inconnue, une crate retirée ou non maintenue ; `.github/workflows/rust.yml` construit "
        "un SBOM CycloneDX 1.5 de chaque binaire livré — le plan de contrôle et l'agent pour Linux, l'interface pour WebAssembly — avec `cargo cyclonedx` à la "
        "version qu'épingle `security/tools.txt`, et échoue sur un SBOM vide. Les outils qui construisent l'interface sont épinglés eux aussi : dx et wasm-bindgen "
        "dans `security/tools.txt`, le wasm-opt de binaryen et esbuild par leur empreinte, et dx interdit de télécharger quoi que ce soit (`NO_DOWNLOADS`). "
        "`.github/workflows/release-rust.yml` rattache les SBOM CycloneDX des binaires et des images à chaque version `v2.*`, signés par cosign."),
    "V15.1.3": rule("done", "The annex \"Limits and anti-automation\" names the expensive operations (Argon2, migrations).", "L'annexe « Limites et anti-automatisation » nomme les opérations coûteuses (Argon2, migrations)."),
    "V15.2.1": rule("partial",
        "`cargo deny check` (RustSec advisories, yanked and unmaintained crates, licences, sources) is configured in `deny.toml` and run by the `checks` job of "
        "`.github/workflows/rust.yml` — it already made the workspace leave chrono, declared unmaintained — and fails on any advisory not accepted there with "
        "its reason, stricter than the time frames `docs/*/DEPENDENCY_UPDATES*` sets (7, 30, 90, 180 days; V15.1.1); the `vulnerabilities` job scans the "
        "three SBOMs with the grype the agent audits targets with (pinned by digest, held to it by "
        "`the_pipeline_audits_vectispire_with_the_targets_grype`) and fails on a fixable high or critical. Re-assessed after CI went live, still partial: it runs on a push only, so an advisory "
        "published against an unchanged `Cargo.lock` is seen at the next push, however late — no scheduled run holds the 7-day frame; a fixable medium or "
        "low that only grype reports fails nothing, and nothing counts its 90 or 180 days; and the quarterly update outside any advisory is a rule no check "
        "enforces.",
        "`cargo deny check` (avis RustSec, crates retirées ou non maintenues, licences, sources) est configuré dans `deny.toml` et lancé par le job `checks` de "
        "`.github/workflows/rust.yml` — il a déjà fait quitter chrono, déclarée non maintenue, à l'espace de travail — et échoue sur tout avis qui n'y est pas "
        "accepté avec sa raison, plus strict que les délais que fixe `docs/*/DEPENDENCY_UPDATES*` (7, 30, 90, 180 jours ; V15.1.1) ; le job `vulnerabilities` "
        "analyse les trois SBOM avec le grype dont l'agent audite les cibles (épinglé par empreinte, tenu à lui par "
        "`the_pipeline_audits_vectispire_with_the_targets_grype`) et échoue sur un avis élevé ou critique corrigeable. Réévalué après mise en service de la CI, toujours partiel : il ne tourne "
        "que sur un push, si bien qu'un avis publié contre un `Cargo.lock` inchangé n'est vu qu'au push suivant, si tard soit-il — aucune exécution planifiée "
        "ne tient le délai de 7 jours ; un avis moyen ou faible corrigeable que seul grype signale ne fait rien échouer, et rien ne compte ses 90 ou 180 jours ; "
        "et la mise à jour trimestrielle hors avis est une règle qu'aucun contrôle n'impose.",
        f"deny.toml, {SCN}/src/images.rs (the_pipeline_audits_vectispire_with_the_targets_grype)"),
    "V15.2.2": rule("done",
        "Argon2 runs on blocking threads under a semaphore of 4, a permit waited for 10 s at most, then 503 `Retry-After`; an API key verified within the last minute is not derived again "
        "(`key_cache`: the token's SHA-256, its row still read on every request), so pipeline calls do not take the sign-ins' permits. Bodies are bounded at 1 MiB. "
        "A request is bounded in time (60 s, ten minutes for the documents and uploads `pipeline::LONG_ROUTES` names, then a 503 problem), the requests in flight in number "
        "(64 by default — `DEFAULT_POOL_SIZE` 16 × 4 — then 503 `Retry-After` at once, the health probe never shed), a statement of the serving pool in time (60 s by default: PostgreSQL's `statement_timeout`, MySQL's "
        "`max_execution_time` on `select`s), and a database with no free connection answers 503 `Retry-After`, not a 500. "
        "A PDF is drawn on a blocking thread and stops at 5,000 pages (`pdf::MAX_PAGES`), refused with 409 `document-too-large`.",
        "Argon2 s'exécute sur des threads bloquants sous un sémaphore de 4, un permis attendu 10 s au plus, puis 503 `Retry-After` ; une clé d'API vérifiée dans la dernière minute n'est pas "
        "dérivée à nouveau (`key_cache` : le SHA-256 du jeton, sa ligne toujours lue à chaque requête), les appels des pipelines ne prennent donc pas les permis des connexions. Les corps sont bornés à 1 Mio. "
        "Une requête est bornée dans le temps (60 s, dix minutes pour les documents et envois que nomme `pipeline::LONG_ROUTES`, puis un problème 503), les requêtes en cours en nombre "
        "(64 par défaut — `DEFAULT_POOL_SIZE` 16 × 4 — puis 503 `Retry-After` aussitôt, la sonde de santé jamais délestée), une instruction du pool de service dans le temps (60 s par défaut : `statement_timeout` de PostgreSQL, "
        "`max_execution_time` de MySQL sur les `select`), et une base sans connexion libre répond 503 `Retry-After`, non une 500. "
        "Un PDF est dessiné sur un thread bloquant et s'arrête à 5 000 pages (`pdf::MAX_PAGES`), refusé en 409 `document-too-large`.",
        f"{SRV}/src/state.rs, {SRV}/src/pdf/layout.rs (tests::the_page_count_is_bounded), "
        f"{SRV}/src/http/pipeline.rs (tests::a_request_past_its_deadline_is_stopped_and_a_document_has_longer, tests::past_the_limit_a_request_is_shed_at_once), "
        f"{SRV}/src/http/error.rs (tests::an_exhausted_pool_is_a_503_asking_to_come_back), "
        f"{SRV}/tests/ci_api.rs (a_verified_key_skips_its_derivation_and_its_row_still_decides), "
        f"{DB} (an_exhausted_pool_is_busy, the_statement_timeout_is_set_on_connect_and_cuts_a_runaway_query)"),
    "V15.2.3": rule("done", "The test fixtures and their SQL are compiled only with the `db-tests` feature, never into a binary.", "Les données de test et leur SQL ne sont compilés qu'avec la feature `db-tests`, jamais dans un binaire.", f"{STO}/Cargo.toml"),
    "V15.3.1": rule("done", "Responses are typed views; a password hash, a session hash or a key never reaches a response type.", "Les réponses sont des vues typées ; une empreinte de mot de passe, de session ou une clé n'atteint jamais un type de réponse.", f"{DFI}/src/api.rs"),
    "V15.3.2": rule("done", "Neither the agent's HTTP client nor the control plane's outbound sender follows a redirect; the sender hands a 3xx back to its caller as a failure.", "Ni le client HTTP de l'agent ni l'émetteur sortant du plan de contrôle ne suivent de redirection ; l'émetteur rend un 3xx à l'appelant comme un échec.", f"{AGT}/src/protocol.rs, {SRV}/tests/outbound_send.rs (a_redirect_is_not_followed)"),
    "V15.3.3": rule("done", "Request bodies deserialize into structs naming each accepted field; nothing binds a request onto an entity.", "Les corps de requête se désérialisent en structures nommant chaque champ accepté ; rien ne lie une requête à une entité.",
        f"{HTTP} (an_extra_privileged_member_in_a_body_changes_nothing)"),
    "V15.3.4": rule("done",
        "The client's address is resolved once, at the head of the chain (`client_address::resolve`, Java's `ClientAddressFilter`), and read by every throttle and "
        "every audit entry: the peer, or — from a peer `VECTISPIRE_TRUSTED_PROXIES` names — the leftmost `X-Forwarded-For` hop a trusted proxy wrote that is not "
        "itself trusted, every line of the header in order, a port dropped, a hop that is no address standing for nobody. The setting is read as Spring's "
        "`IpAddressMatcher` reads it and a malformed one stops the start; the JVM's answers, the real Spring jar's included, are pasted in the parity tests. "
        "An IPv6 client counts on its /64.",
        "L'adresse du client est résolue une seule fois, en tête de chaîne (`client_address::resolve`, le `ClientAddressFilter` de Java), et lue par chaque "
        "limitation et chaque entrée d'audit : le pair, ou — depuis un pair que nomme `VECTISPIRE_TRUSTED_PROXIES` — le saut le plus à gauche écrit par un proxy de "
        "confiance qui n'est pas lui-même de confiance, chaque ligne de l'en-tête dans l'ordre, le port retiré, un saut qui n'est pas une adresse ne désignant "
        "personne. Le paramètre est lu comme le lit `IpAddressMatcher` de Spring et une valeur mal formée arrête le démarrage ; les réponses de la JVM, celles du "
        "vrai jar Spring comprises, sont recopiées dans les tests de parité. Un client IPv6 compte sur son /64.",
        f"{DOM}/tests/regression_client_address.rs, {SRV}/tests/deployment_controls.rs (behind_a_trusted_proxy_the_audit_names_the_client, "
        "behind_a_trusted_proxy_each_client_has_its_own_bucket), "
        f"{SRV}/src/services/controls.rs (tests::a_malformed_setting_stops_the_start_naming_it)"),
    "V15.3.5": rule("done", "Rust's type system: no implicit coercion, enumerations compared by variant.", "Le système de types de Rust : aucune coercition implicite, énumérations comparées par variante."),
    "V15.3.6": rule("na", "No JavaScript is written: the interface is Rust compiled to WebAssembly.", "Aucun JavaScript n'est écrit : l'interface est du Rust compilé en WebAssembly."),
    "V15.3.7": rule("done", "A repeated query parameter is refused by the typed extractor rather than resolved one way or the other.", "Un paramètre de requête répété est refusé par l'extracteur typé plutôt que résolu dans un sens ou dans l'autre.", f"{HTTP} (trace_is_refused_and_a_repeated_parameter_too)"),

    # ------------------------------------------------------------------ V16 Security Logging and Error Handling
    "V16.1.1": rule("done", "The annex \"Logging\".", "L'annexe « Journalisation »."),
    "V16.2.1": rule("done", "Audit entries carry when (UTC), who, the address, the user agent, the operation and the resource; process logs are structured JSON with a timestamp and a target.", "Les entrées d'audit portent quand (UTC), qui, l'adresse, l'agent utilisateur, l'opération et la ressource ; les journaux du processus sont en JSON structuré avec horodatage et cible.", f"{STO}/src/platform/audit.rs"),
    "V16.2.2": rule("done", "UTC everywhere: the database sessions are set to UTC, the audit hash uses ISO-8601 with `Z`.", "UTC partout : les sessions de base sont réglées en UTC, l'empreinte d'audit utilise l'ISO-8601 avec `Z`.", f"{DOM}/tests/regression.rs"),
    "V16.2.3": rule("done", "Logs go to standard output and the audit table only, as the annex states.", "Les journaux vont sur la sortie standard et dans la table d'audit uniquement, comme l'annexe l'énonce."),
    "V16.2.4": rule("done", "JSON lines (`tracing-subscriber`), readable by any collector.", "Lignes JSON (`tracing-subscriber`), lisibles par tout collecteur."),
    "V16.2.5": rule("done", "Every password, code, token, key and seed a request, an answer, a task or the configuration holds is one type, `vectispire_kernel::secret::Secret` (server, storage, agent and interface alike): `Debug` writes `<redacted>`, no `Display`, wiped on drop; a decrypted value is one too (`Decrypted`, `open`, Vault's plaintext), and so are a generated encryption key and a normalised passphrase while they live; the start-up log shows the key count, not the keys; `vectispire migrate` names its two databases without their credentials (`migration::Endpoint`), and takes a `jdbc:` URL's password from the environment or a file rather than the command line.", "Chaque mot de passe, code, jeton, clé et graine que porte une requête, une réponse, une tâche ou la configuration est d'un seul type, `vectispire_kernel::secret::Secret` (serveur, stockage, agent et interface) : `Debug` écrit `<redacted>`, pas de `Display`, effacé à la libération ; une valeur déchiffrée en est un aussi (`Decrypted`, `open`, le clair de Vault), comme une clé de chiffrement générée et une phrase de passe normalisée le temps qu'elles vivent ; le journal de démarrage montre le nombre de clés, pas les clés ; `vectispire migrate` nomme ses deux bases sans leurs identifiants (`migration::Endpoint`) et lit le mot de passe d'une URL `jdbc:` dans l'environnement ou un fichier plutôt que sur la ligne de commande.", f"{CRY}/src/key.rs (tests::a_generated_key_is_used_as_is), {DPL}/src/credentials.rs (tests::a_secret_is_never_printed), {DOM}/tests/secrets_redacted.rs (the_requests_and_answers_that_carry_a_secret_never_print_it, the_values_read_from_a_request_never_print_their_secret), {SRV}/src/cli/migration.rs (tests::a_password_never_reaches_the_log)"),
    "V16.3.1": rule("done", "`LOGIN_SUCCESS`, `LOGIN_FAILURE`, `LOGIN_BLOCKED`, `PASSWORD_CHANGED` are audited with address and user agent. Every attempt that was checked is recorded, success or failure; of the attempts the throttle refused before checking anything, the first of a client in ten minutes and the twentieth are, the entry saying that more are counted and not recorded (annex, \"Limits and anti-automation\").", "`LOGIN_SUCCESS`, `LOGIN_FAILURE`, `LOGIN_BLOCKED`, `PASSWORD_CHANGED` sont audités avec adresse et agent utilisateur. Toute tentative vérifiée est enregistrée, succès ou échec ; des tentatives que la limitation a refusées avant de rien vérifier, la première d'un client en dix minutes et la vingtième le sont, l'entrée disant que les suivantes sont comptées et non enregistrées (annexe, « Limites et anti-automatisation »).", f"{HTTP} (failures_are_uniform_throttled_and_audited)"),
    "V16.3.2": rule("done", "A role refusal is audited `ACCESS_DENIED` with the path and the account; so is a session, a key or an agent presented on `/scim`, and the address that empties its budget of refused bearer credentials.", "Un refus de rôle est audité `ACCESS_DENIED` avec le chemin et le compte ; de même une session, une clé ou un agent présentés sur `/scim`, et l'adresse qui épuise son budget d'identifiants porteurs refusés.", f"{HTTP} (a_role_marker_is_not_authorization), {SRV}/tests/scim.rs (scim_takes_the_token_and_nothing_else, refused_bearer_tokens_are_counted_and_capped)"),
    "V16.3.3": rule("done",
        "The security events Java defines (`SecurityEventType`, the SIEM catalogue with its frozen signature ids) are ported, and each is signalled from the audit entry "
        "of what it describes (`Record::signalling`, or the operation alone through `signalled_by`, whose match has no wildcard) or from the transaction that caused it: "
        "account, grant, key, agent, plugin and setting changes, triage settled, approved and refused, a critical KEV found, a secret found, a refused gate, the forges' "
        "and trackers' token alerts (`INTEGRATION_TOKEN_EXPIRING`, `_STOPPED`, `_RESTORED`), a project exported (`PROJECT_EXPORTED`), a scan's evidence bundle downloaded (`SCAN_EVIDENCE_EXPORTED`), a report plugin changed or refused (`REPORT_PLUGIN_CHANGED`, `REPORT_PLUGIN_REFUSED`), a standing triage rule activated, retired or revoked (`TRIAGE_RULE_ACTIVATED`, `TRIAGE_RULE_ENDED`). Attempts to bypass a control are among them: `ACCESS_DENIED` for a role refusal and a wrong credential on `/scim`, a throttled "
        "sign-in, a refused bearer budget, a second factor's failure ceiling and a spent backup code, an agent's result refused for its attestation, a refused SARIF or "
        "report import, a refused sign-off, a tracker contradicting a triage. A remediation deadline passed is `SLA_BREACHED`, once per issue, "
        "as severe as the issue and stamped when the window closed, marked in the transaction that queues it (Java's `SlaBreachTask`).",
        "Les événements de sécurité que Java définit (`SecurityEventType`, le catalogue SIEM et ses identifiants de signature figés) sont portés, et chacun est signalé "
        "depuis l'entrée d'audit de ce qu'il décrit (`Record::signalling`, ou l'opération seule par `signalled_by`, dont le `match` n'a pas de joker) ou depuis la "
        "transaction qui l'a causé : changements de comptes, d'accès, de clés, d'agents, de plugins et de paramètres, triage réglé, approuvé et refusé, KEV critique "
        "trouvée, secret trouvé, gate refusé, alertes de jetons des forges et des gestionnaires de tickets (`INTEGRATION_TOKEN_EXPIRING`, `_STOPPED`, `_RESTORED`), projet exporté (`PROJECT_EXPORTED`), paquet de preuves d'un scan téléchargé (`SCAN_EVIDENCE_EXPORTED`), plugin de rapport modifié ou refusé (`REPORT_PLUGIN_CHANGED`, `REPORT_PLUGIN_REFUSED`), règle de triage permanente activée, retirée ou révoquée (`TRIAGE_RULE_ACTIVATED`, `TRIAGE_RULE_ENDED`). Les tentatives de contournement en font partie : "
        "`ACCESS_DENIED` pour un refus de rôle et un mauvais identifiant sur `/scim`, une connexion limitée, un budget de porteurs épuisé, le plafond d'échecs d'un "
        "second facteur et un code de secours utilisé, le résultat d'un agent refusé pour son attestation, un import SARIF ou de rapport refusé, une validation refusée, "
        "un gestionnaire de tickets qui contredit un triage. Un délai de remédiation dépassé est "
        "`SLA_BREACHED`, une fois par problème, aussi grave que le problème et daté de la fin de sa fenêtre, marqué dans la transaction qui le met en "
        "file (`SlaBreachTask` de Java).",
        f"{DAS}/src/siem/tests.rs (the_unambiguous_operations_signal_their_event_on_their_own, the_ambiguous_operations_signal_nothing_by_themselves), {HTTP} (a_throttled_sign_in_a_secret_found_and_a_broken_chain_are_told_to_the_siem, a_refused_gate_is_told_to_the_siem_with_its_verdict, a_role_marker_is_not_authorization), {SRV}/tests/siem.rs (a_new_high_secret_is_announced_once_with_its_rule_and_never_its_description), "
        f"{SRV}/tests/housekeeping.rs (a_passed_deadline_is_told_to_the_soc_once, a_breach_another_instance_announced_meanwhile_is_not_announced_again), "
        f"{SRV}/tests/forges.rs (a_forge_token_s_expiry_is_announced_once_per_change)"),
    "V16.3.4": rule("done",
        "An unexpected failure — a panic included — is logged at error level under the request's id (`x-request-id`, the client's when it is a plain token, echoed on every answer), "
        "which the 500 problem quotes as its correlation id; a background job that panics is logged with its name and restarted.",
        "Un échec inattendu — une panique comprise — est journalisé en erreur sous l'identifiant de la requête (`x-request-id`, celui du client s'il est un jeton simple, renvoyé sur chaque réponse), "
        "que le problème 500 cite comme identifiant de corrélation ; une tâche de fond qui panique est journalisée avec son nom et relancée.",
        f"{SRV}/src/http/error.rs, {SRV}/src/http/pipeline.rs (tests::a_failure_quotes_the_request_id_as_its_correlation_id, tests::a_panic_is_a_500_problem_with_its_headers), "
        f"{SRV}/src/jobs/maintenance.rs (tests::a_panicking_job_is_reported_restarted_and_healthy_once_it_holds)"),
    "V16.4.1": rule("done", "Process logs are JSON, so a value cannot forge a line; audit values are bound parameters.", "Les journaux du processus sont en JSON, une valeur ne peut donc pas forger de ligne ; les valeurs d'audit sont des paramètres liés."),
    "V16.4.2": rule("done",
        "The audit log is read by the governance roles and the audit reader only — a role that reads it without seeing the estate — and has no route that edits or deletes an entry; it is a hash chain whose verification detects an edit or "
        "a deletion inside it. The deletion the chain cannot see — the newest entry, which nobody descends from — is seen by the mirror (`VECTISPIRE_AUDIT_MIRROR`, "
        "Java's file mirror: every entry appended as a JSON line before its transaction commits), which the verification compares as a multiset of entry hashes: "
        "`intact` is false and the SIEM told when the mirror holds an entry the table lost. Without a mirror the verification answers `mirrored: false`. "
        "An entry pseudonymised by an account's deletion is no longer compared with its hash; the deletion's own entry seals every erased entry as it stands (a digest in its description, under its hash), "
        "and the verification — the route's and the offline verifier's — compares them with the newest seal: an entry rewritten and marked erased, or an erased entry edited afterwards, breaks the chain.",
        "Le journal d'audit n'est lu que par les rôles de gouvernance et le lecteur d'audit — un rôle qui le lit sans voir le parc — et aucune route n'en modifie ni n'en supprime une entrée ; c'est une chaîne d'empreintes dont la "
        "vérification détecte une modification ou une suppression en son sein. La suppression que la chaîne ne voit pas — l'entrée la plus récente, dont personne ne "
        "descend — est vue par le miroir (`VECTISPIRE_AUDIT_MIRROR`, le miroir fichier de Java : chaque entrée ajoutée en ligne JSON avant la validation de sa "
        "transaction), que la vérification compare comme un multiensemble d'empreintes : `intact` est faux et le SIEM averti quand le miroir détient une entrée que "
        "la table a perdue. Sans miroir, la vérification répond `mirrored: false`. "
        "Une entrée pseudonymisée par la suppression d'un compte n'est plus comparée à son empreinte ; l'entrée de la suppression scelle toutes les entrées effacées telles qu'elles sont (une empreinte dans sa description, sous sa propre empreinte), "
        "et la vérification — celle de la route et celle du vérificateur hors ligne — les compare au sceau le plus récent : une entrée réécrite et marquée effacée, ou une entrée effacée puis modifiée, casse la chaîne.",
        f"{DB} (the_audit_chain_holds_under_concurrent_writers), {SRV}/tests/deployment_controls.rs (the_mirror_sees_the_deletion_the_chain_cannot), "
        f"{DPL}/src/audit_mirror.rs (tests::a_deleted_tail_and_an_unmirrored_insert_are_each_counted), "
        f"{DPL}/src/audit.rs (tests::an_entry_rewritten_and_marked_erased_by_an_old_erasure_breaks_the_chain, tests::erased_entries_no_erasure_seals_break_the_chain), "
        f"{SRV}/tests/administration.rs (a_deleted_account_is_erased_and_the_chain_still_verifies), crates/vectispire-verify/tests/tampering.rs (an_entry_hidden_behind_an_erasure_is_seen_offline)"),
    "V16.4.3": rule("done",
        "Security events are sent to a separate system: the SIEM export (CEF over HTTP or syslog UDP/TCP/TLS, behind the outbound guard), queued in the transaction of what they describe — an audit entry that signals one, a refused gate, a secret found, a throttled sign-in — and relayed with retries; a tampered audit trail is told through the outbox the tampering did not touch. Every audit entry is also copied to the mirror file (`VECTISPIRE_AUDIT_MIRROR`), outside the database, for a log collector to ship off the host.",
        "Les événements de sécurité partent vers un système séparé : l'export SIEM (CEF en HTTP ou syslog UDP/TCP/TLS, derrière la garde sortante), mis en file dans la transaction de ce qu'ils décrivent — une entrée d'audit qui en signale un, un gate refusé, un secret trouvé, une connexion limitée — et relayés avec reprises ; un journal d'audit falsifié est signalé par l'outbox que la falsification n'a pas touchée. Chaque entrée d'audit est aussi copiée dans le fichier miroir (`VECTISPIRE_AUDIT_MIRROR`), hors de la base, qu'un collecteur expédie hors de l'hôte.",
        f"{HTTP} (a_throttled_sign_in_a_secret_found_and_a_broken_chain_are_told_to_the_siem, a_refused_gate_is_told_to_the_siem_with_its_verdict), {SRV}/tests/siem_send.rs, {SRV}/tests/deployment_controls.rs (the_mirror_sees_the_deletion_the_chain_cannot)"),
    "V16.5.1": rule("done", "A 500 answers a generic sentence and a reference; the cause stays in the log.", "Une 500 répond une phrase générique et une référence ; la cause reste dans le journal.", f"{SRV}/src/http/error.rs"),
    "V16.5.2": rule("done",
        "The database unreachable, or a background job crash-looping (the outbox relay, the lease reclaim…): health answers `DOWN` (503) and requests fail with a problem; nothing is served from a stale state. "
        "A change whose client goes away is carried out to its end, its audit entry included.",
        "Base injoignable, ou une tâche de fond qui plante en boucle (le relais de l'outbox, la reprise des baux…) : la santé répond `DOWN` (503) et les requêtes échouent par un problème ; rien n'est servi depuis un état périmé. "
        "Une modification dont le client s'en va est menée à son terme, son entrée d'audit comprise.",
        f"{SRV}/src/routes/platform/health.rs, {HTTP} (the_pipeline_wraps_the_router_the_binary_serves, a_change_whose_client_went_away_still_leaves_its_audit_entry)"),
    "V16.5.3": rule("done", "Fail closed: an account with a second factor is let in on its code, never on its password alone, a gate policy applying the coverage rule fails a target whose inventory holds an ecosystem no installed rule reads, and rules that no longer read back are refused rather than replaced by the bundled rule alone, a credential never leaves in the clear: an agent without a verified sealing key is handed no scan carrying one, and its poll answers 412 when only those are left, an audit failure never hides behind success; the agent and the built-in worker claim no scan they cannot run (an executor that cannot — a Docker daemon that does not answer a ping, a Kubernetes Role that cannot create a pod — reports itself unavailable, and is handed nothing; a Kubernetes executor whose namespace would admit a privileged pod, or whose scan pods reach the API server, stops the agent at start), a scanner that failed leaves its result absent, never empty (decision 0007), refuses a credential that arrives in the clear or will not open, and hands back no result after a failed run — a failure report, which resolves nothing.", "Échec sûr : un compte à second facteur n'entre que sur son code, jamais sur son seul mot de passe, une politique de gate qui applique la règle de couverture fait échouer une cible dont l'inventaire contient un écosystème qu'aucune règle installée ne lit, et des règles qui ne se relisent plus sont refusées plutôt que remplacées par la seule règle livrée, un identifiant ne part jamais en clair : un agent sans clé de scellement vérifiée ne reçoit aucun scan qui en porte, et sa réclamation répond 412 quand il ne reste qu'eux, un échec d'audit n'est jamais masqué ; l'agent et l'exécuteur intégré ne réclament aucun scan qu'ils ne savent pas exécuter (un exécuteur qui ne le peut pas — un démon Docker qui ne répond pas à un ping, un rôle Kubernetes qui ne peut créer de pod — se déclare indisponible et ne reçoit rien ; un exécuteur Kubernetes dont l'espace de noms admettrait un pod privilégié, ou dont les pods de scan atteignent le serveur d'API, arrête l'agent au démarrage), un scanner en échec laisse son résultat absent, jamais vide (décision 0007), refuse un identifiant arrivé en clair ou qui ne s'ouvre pas, et ne rend aucun résultat après une exécution en échec — un rapport d'échec, qui ne résout rien.", f"{HTTP} (gate_inputs_and_refusals, the_coverage_rule_fails_a_target_whose_ecosystem_no_installed_rule_reads, a_delegated_agent_is_handed_a_credential_only_sealed_for_its_verified_key), {SRV}/tests/access.rs (enrolment_then_a_sign_in_in_two_steps), {SRV}/src/jobs/dispatch.rs, "
        f"{SRV}/tests/built_in_worker.rs (a_daemon_that_does_not_answer_claims_nothing_and_the_screen_says_why), {AGT}/src/main.rs, {AGT}/tests/protocol.rs (a_credential_in_the_clear_is_refused_as_permanent_and_never_run), {SCN}/tests/docker.rs (a_scanner_that_cannot_run_leaves_its_field_absent_and_the_others_stand), "
        f"{SCN}/tests/kubernetes.rs (a_scans_namespace_that_would_admit_a_privileged_pod_stops_the_start, without_policies_the_start_is_refused, an_online_policy_that_lets_scan_pods_reach_the_api_server_is_refused, a_scan_pod_that_still_reaches_the_api_server_never_starts_its_scanner, an_account_without_the_role_is_unavailable_with_the_api_server_s_answer)"),

    # ------------------------------------------------------------------ V17 WebRTC
    "V17": rule("na", "No WebRTC.", "Pas de WebRTC."),
}
