# Security architecture & STRIDE threat model / Architecture de sécurité & modèle de menaces STRIDE

The formal threat analysis for **Vectispire 2.0.0** (the Rust + Dioxus 0.7 control plane, storage,
remote agent, and offline verifier in [`vectispire-rust/`](../../../vectispire-rust/)) — one pass per
STRIDE category: Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation
of Privilege — each paired with the Rust mechanism that answers it.

L'analyse formelle des menaces pour **Vectispire 2.0.0** (plan de contrôle, stockage, agent distant
et vérificateur hors ligne en Rust + Dioxus 0.7 dans [`vectispire-rust/`](../../../vectispire-rust/))
— une passe par catégorie STRIDE : usurpation, altération, répudiation, divulgation, déni de
service, élévation de privilège — chacune associée au mécanisme Rust qui y répond.

- **[STRIDE threat model (English)](en/STRIDE_THREAT_MODEL.en.md)**
- **[Modélisation des menaces STRIDE (Français)](fr/STRIDE_THREAT_MODEL.fr.md)**

Vectispire 2.0.0 (`vectispire-rust/`) is assessed requirement by requirement against OWASP ASVS 5.0,
level 2 — generated, with each control's proof. Vectispire 2.0.0 (`vectispire-rust/`) est évalué
exigence par exigence selon l'OWASP ASVS 5.0, niveau 2 — registre généré, avec la preuve de chaque
contrôle.

- **[OWASP ASVS register — Rust (English)](en/ASVS_RUST.en.md)**
- **[Registre OWASP ASVS — Rust (Français)](fr/ASVS_RUST.fr.md)**

The narrative summary is [03 — Security](../en/03-security.md) ·
[03 — Sécurité](../fr/03-security.md): that page gives the shape of the problem, these give the
enumeration.

---

## The four boundaries, in one paragraph each / Les quatre frontières, en un paragraphe chacune

**Scan container and pod isolation.** `ContainerExecutor` runs Docker scanners with `CapDrop: ALL`,
a read-only root filesystem, `no-new-privileges`, and `NetworkMode: none` except where a tool must
fetch its database; Kubernetes pods enforce `automountServiceAccountToken: false`,
`runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`,
`seccompProfile: RuntimeDefault`, and `NetworkPolicy` isolation. The code being analysed is hostile
by assumption.

**Isolation des conteneurs et pods d'analyse.** `ContainerExecutor` lance les analyseurs Docker avec
`CapDrop: ALL`, une racine en lecture seule, `no-new-privileges` et `NetworkMode: none` sauf là où
un outil doit récupérer sa base ; les pods Kubernetes imposent `automountServiceAccountToken: false`,
`runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`,
`seccompProfile: RuntimeDefault` et une `NetworkPolicy`. Le code analysé est hostile par hypothèse.

**Remote agent isolation.** Enforced by the Rust crate graph itself: `vectispire-agent` and
`vectispire-scanning` hold zero dependency on `vectispire-storage` or `sqlx` (`deny.toml` and
`tests/isolation.rs`) — no SQL driver exists to open a database connection, and the agent never
holds `ENCRYPTION_KEY`. It communicates over HTTPS long polling (`rustls`), signs results with its
pinned Ed25519 key, and receives delegated credentials sealed for its ephemeral X25519 key.

**Isolation des agents distants.** Garantie par le graphe de crates Rust lui-même :
`vectispire-agent` et `vectispire-scanning` n'ont aucune dépendance envers `vectispire-storage` ni
`sqlx` (`deny.toml` et `tests/isolation.rs`) — aucun pilote SQL n'existe pour ouvrir une connexion
en base, et l'agent ne détient jamais `ENCRYPTION_KEY`. Il communique par long polling HTTPS
(`rustls`), signe ses résultats avec sa clé Ed25519 épinglée et reçoit les identifiants délégués
scellés pour sa clé X25519 éphémère.

**Data at rest.** AES-256-GCM (`v2:`, 96-bit nonce, row context AAD) or HashiCorp Vault Transit
(`vault:v<n>:…`) across 14 sealed stores, under a key the process receives and never stores; in-memory
secrets are wrapped in `Secret(Zeroizing<String>)`, zeroized on drop and redacted from `Debug`.

**Données au repos.** AES-256-GCM (`v2:`, nonce 96 bits, donnée associée de ligne) ou HashiCorp
Vault Transit (`vault:v<n>:…`) sur 14 magasins scellés, sous une clé que le processus reçoit sans
jamais la stocker ; en mémoire, les secrets sont encapsulés dans `Secret(Zeroizing<String>)`, effacés
à la libération et masqués dans `Debug`.

**Audit log integrity.** A SHA-256 hash chain (`t_audit_log`), mirrored after commit on a dedicated
OS thread to an append-only NDJSON file (`VECTISPIRE_AUDIT_MIRROR`), anchored externally via
RFC 3161 timestamping authority tokens (`t_audit_anchor`), and verifiable offline without the server
or database by `vectispire-verify`.

**Intégrité du journal d'audit.** Une chaîne de hachage SHA-256 (`t_audit_log`), doublée après
validation sur un thread système dédié vers un fichier NDJSON en ajout seul
(`VECTISPIRE_AUDIT_MIRROR`), ancrée hors de la base par des jetons RFC 3161 (`t_audit_anchor`) et
vérifiable hors ligne sans serveur ni base par `vectispire-verify`.
