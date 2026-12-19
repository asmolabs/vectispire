//! The compliance controls in French. Their names, details and guidance are the server's English — CI/CD
//! contracts, Java's to the byte (`vectispire_domain::compliance`), so the wire cannot carry a second
//! language. The screen translates them here instead: a name by its control's id, a sentence by the template
//! the engine filled. A sentence no template knows is shown as it came, never dropped; the tests run the
//! engine itself over every branch and fail if any English survives, so a new sentence there cannot
//! slip through untranslated.

use super::Lang;

/// A control's name in the reader's language; one no entry knows keeps the name it came with.
#[must_use]
pub fn control_name<'a>(lang: Lang, id: &str, english: &'a str) -> &'a str {
    if lang == Lang::En {
        return english;
    }
    match id {
        "NIS2-ART21-VULN" => "Gestion et remédiation des vulnérabilités",
        "NIS2-ART21-SUPPLY" => {
            "Sécurité de la chaîne d'approvisionnement et nomenclature logicielle (SBOM)"
        }
        "NIS2-ART21-CRYPTO" => "Cryptographie et gestion des secrets",
        "NIS2-ART21-GOV" => "Gouvernance de la sécurité et application du gate",
        "ISO-A.8.8" => "Gestion des vulnérabilités techniques",
        "ISO-A.8.28" => "Pratiques de codage sécurisé",
        "ISO-A.8.9" => "Sécurité de la configuration et de l'infrastructure as code",
        "ISO-A.5.15" => "Contrôle d'accès et protection des secrets",
        "CRA-ART14-NOTIF" => "Vulnérabilités activement exploitées — art. 14(1) (KEV de la CISA)",
        "CRA-ANNEX1-SBOM" => "SBOM lisible par machine — annexe I, partie II (1)",
        "CRA-ART13-LIFECYCLE" => "Composants tiers et période de support — art. 13(5), 13(8)",
        "CRA-ANNEX1-VULN" => {
            "Gestion des vulnérabilités et mises à jour de sécurité — annexe I, partie II (2) ; art. 13(8)"
        }
        "DORA-ART09-ICT" => "Gestion du risque lié aux TIC et tests continus",
        "DORA-ART11-THIRD" => {
            "Risque lié aux prestataires tiers de TIC et gouvernance des dépendances"
        }
        "DORA-ART13-SECRETS" => "Contrôle d'accès et prévention des fuites de secrets",
        "DORA-ART16-INCIDENT" => "Piste d'audit et conservation des preuves",
        "PCI-REQ-6.3" => "Sécurité du développement logiciel",
        "PCI-REQ-6.4" => "Remédiation des vulnérabilités publiques",
        "PCI-REQ-6.5" => "Protection contre les failles logicielles et les secrets",
        "PCI-REQ-10.2" => "Mise en œuvre des journaux d'audit",
        "SOC2-CC6.8" => "Prévention des modifications non autorisées et du code malveillant",
        "SOC2-CC7.1" => "Évaluation des vulnérabilités et détection des menaces",
        "SOC2-CC6.6" => "Accès logique et gestion des secrets",
        "SOC2-CC7.2" => "Surveillance des incidents de sécurité et journalisation d'audit",
        _ => english,
    }
}

/// The engine's sentences, `{}` standing for a number. A template that contains another comes first: the
/// guidance that ends "…in this log, or have every account enrol…" before the one that ends at "…in this log."
/// The capping reasons are written without their full stop, as the engine writes them before adding it.
const TEMPLATES: &[(&str, &str)] = &[
    // An estate with nothing observed.
    (
        "No target is registered: nothing here measures this control yet.",
        "Aucune cible n'est enregistrée : rien ici ne mesure encore ce contrôle.",
    ),
    (
        "None of the {} target(s) has ever been scanned successfully: nothing here measures this control yet.",
        "Aucune des {} cible(s) n'a jamais été analysée avec succès : rien ici ne mesure encore ce contrôle.",
    ),
    (
        "None of the {} target(s) has a successful scan within the last {} days: nothing here measures this control as it stands.",
        "Aucune des {} cible(s) n'a d'analyse réussie dans les {} derniers jours : rien ici ne mesure ce contrôle tel qu'il est.",
    ),
    (
        "Register and scan the estate: a control cannot be evidenced before anything has been observed.",
        "Enregistrez et analysez le parc : un contrôle ne peut être démontré avant que quoi que ce soit ait été observé.",
    ),
    // What the platform switched off caps.
    (
        "Four-eyes approval is disabled, so whoever marks an issue fixed settles it alone, until the next scan contradicts a fix that was not one — an exemption (not affected, risk accepted) still takes a second person, whatever this setting says",
        "L'approbation à quatre yeux est désactivée : qui marque une issue corrigée la règle seul, jusqu'à ce que la prochaine analyse contredise une correction qui n'en était pas une — une exemption (non affecté, risque accepté) demande toujours une seconde personne, quel que soit ce réglage",
    ),
    (
        "Enable triage_four_eyes_required so a fix declared by a developer needs a second person.",
        "Activez triage_four_eyes_required pour qu'une correction déclarée par un développeur demande une seconde personne.",
    ),
    (
        "No encryption key is configured, so secrets stored by Vectispire itself (deployment SSH keys, integration tokens) cannot be encrypted at rest — this control counts only what was found in the scanned repositories",
        "Aucune clé de chiffrement n'est configurée : les secrets que Vectispire conserve lui-même (clés SSH de déploiement, jetons d'intégration) ne peuvent pas être chiffrés au repos — ce contrôle ne compte que ce qui a été trouvé dans les dépôts analysés",
    ),
    (
        "Set ENCRYPTION_KEY (or ENCRYPTION_KEY_FILE) and re-save the stored credentials.",
        "Définissez ENCRYPTION_KEY (ou ENCRYPTION_KEY_FILE) et réenregistrez les identifiants conservés.",
    ),
    (
        "No audit mirror is configured. The hash chain makes a modified entry detectable, but it cannot detect the deletion of an entry nobody descends from — the last one written, which is the one an attacker removes",
        "Aucun miroir d'audit n'est configuré. La chaîne de hachage rend détectable une entrée modifiée, mais pas la suppression d'une entrée dont aucune autre ne descend — la dernière écrite, celle qu'un attaquant supprime",
    ),
    (
        "Configure vectispire.audit.mirror-path and ship the file off the host, so the deletion has to be performed twice in two media.",
        "Configurez vectispire.audit.mirror-path et envoyez le fichier hors de l'hôte : la suppression devra alors être faite deux fois, sur deux supports.",
    ),
    (
        "No identity provider is configured. Every one of the {} active account(s) holding a local password has enrolled a TOTP second factor, but each account chooses it: nothing here requires it of the next account, or keeps one from switching it off",
        "Aucun fournisseur d'identité n'est configuré. Chacun des {} compte(s) actif(s) à mot de passe local a enrôlé un second facteur TOTP, mais chaque compte le choisit : rien ici ne l'impose au compte suivant, ni n'empêche d'y renoncer",
    ),
    (
        "No identity provider is configured, and {} of the {} active account(s) holding a local password have no second factor. The audit chain proves an entry was not altered; it cannot prove the name on it belongs to the person who acted",
        "Aucun fournisseur d'identité n'est configuré, et {} des {} compte(s) actif(s) à mot de passe local n'ont pas de second facteur. La chaîne d'audit prouve qu'une entrée n'a pas été modifiée ; elle ne peut pas prouver que le nom qu'elle porte est celui de la personne qui a agi",
    ),
    (
        "Set VECTISPIRE_OIDC_ISSUER so the organisation's own authentication policy — including its second factor — stands behind every entry in this log, or have every account enrol a TOTP second factor under Account.",
        "Définissez VECTISPIRE_OIDC_ISSUER pour que la politique d'authentification de l'organisation — second facteur compris — soit derrière chaque entrée de ce journal, ou faites enrôler un second facteur TOTP à chaque compte sous Mon compte.",
    ),
    (
        "Set VECTISPIRE_OIDC_ISSUER so the organisation's own authentication policy — including its second factor — stands behind every entry in this log.",
        "Définissez VECTISPIRE_OIDC_ISSUER pour que la politique d'authentification de l'organisation — second facteur compris — soit derrière chaque entrée de ce journal.",
    ),
    (
        "An identity provider is configured, and local password sign-in is still open beside it. Whatever second factor the realm enforces can be walked around through the other door",
        "Un fournisseur d'identité est configuré, et la connexion par mot de passe local reste ouverte à côté. Le second facteur qu'impose le domaine peut être contourné par cette autre porte",
    ),
    (
        "Set VECTISPIRE_PASSWORD_LOGIN=false once single sign-on is verified working. It is refused, loudly, while no provider is configured.",
        "Définissez VECTISPIRE_PASSWORD_LOGIN=false une fois l'authentification unique vérifiée. Ce réglage est refusé, ouvertement, tant qu'aucun fournisseur n'est configuré.",
    ),
    // Vulnerabilities.
    (
        "{} critical CVE(s) detected",
        "{} CVE critique(s) détectée(s)",
    ),
    (
        "{} actively exploited CISA KEV vulnerability(ies)",
        "{} vulnérabilité(s) activement exploitée(s) du catalogue KEV de la CISA",
    ),
    (
        "{} vulnerability(ies) in SLA breach (overdue)",
        "{} vulnérabilité(s) hors délai de remédiation",
    ),
    (
        "{} high severity findings in backlog",
        "{} constat(s) de sévérité haute en attente",
    ),
    (
        "Remediate or triage all critical CVEs immediately.",
        "Corrigez ou triez immédiatement toutes les CVE critiques.",
    ),
    (
        "Apply patches for CISA Known Exploited Vulnerabilities.",
        "Appliquez les correctifs des vulnérabilités du catalogue KEV de la CISA.",
    ),
    (
        "Resolve overdue findings to maintain compliance windows.",
        "Résolvez les constats en retard pour tenir les délais de conformité.",
    ),
    (
        "All vulnerabilities are within SLA thresholds with zero unmitigated criticals.",
        "Toutes les vulnérabilités sont dans les délais, sans aucune critique non traitée.",
    ),
    (
        "Maintain continuous vulnerability scanning and remediation cadence.",
        "Maintenez l'analyse continue des vulnérabilités et un rythme de remédiation régulier.",
    ),
    // The supply chain.
    (
        "Scan the remaining targets: a target with no recorded components has no inventory to exhibit, whether it was never scanned or its scan produced none.",
        "Analysez les cibles restantes : une cible sans composant enregistré n'a pas d'inventaire à montrer, qu'elle n'ait jamais été analysée ou que son analyse n'en ait produit aucun.",
    ),
    (
        "SBOM inventory is complete across all targets.",
        "L'inventaire SBOM est complet sur toutes les cibles.",
    ),
    (
        "{}/{} monitored targets have an active Software Bill of Materials (SBOM).",
        "{}/{} cibles suivies ont une nomenclature logicielle (SBOM) active.",
    ),
    // Secrets.
    (
        "Zero exposed plaintext credentials or tokens detected.",
        "Aucun identifiant ni jeton exposé en clair n'a été détecté.",
    ),
    (
        "Maintain automated Gitleaks pre-commit and pipeline verification.",
        "Maintenez la vérification automatique par Gitleaks avant commit et dans le pipeline.",
    ),
    (
        "{} plaintext secret(s) or API key(s) detected in source code.",
        "{} secret(s) ou clé(s) d'API en clair détecté(s) dans le code source.",
    ),
    (
        "Rotate all leaked secrets immediately and purge from Git history.",
        "Renouvelez immédiatement tous les secrets divulgués et purgez-les de l'historique Git.",
    ),
    // Secure coding.
    (
        "No high-severity static analysis (SAST) flaws identified.",
        "Aucune faille d'analyse statique (SAST) de sévérité haute n'a été identifiée.",
    ),
    (
        "Continue enforcing automated Semgrep rules in development pipelines.",
        "Continuez d'appliquer automatiquement les règles Semgrep dans les pipelines de développement.",
    ),
    (
        "{} code quality / SAST finding(s) detected by Semgrep.",
        "{} constat(s) de qualité de code / SAST détecté(s) par Semgrep.",
    ),
    (
        "Remediate static analysis findings in custom application code.",
        "Corrigez les constats d'analyse statique dans le code applicatif propre.",
    ),
    // Infrastructure as code.
    (
        "Infrastructure-as-Code manifests conform to security baselines.",
        "Les manifestes d'infrastructure as code respectent les référentiels de sécurité.",
    ),
    (
        "Keep IaC configurations locked to CIS security baselines.",
        "Gardez les configurations IaC alignées sur les référentiels de sécurité CIS.",
    ),
    (
        "{} IaC security misconfiguration(s) detected by Checkov.",
        "{} mauvaise(s) configuration(s) de sécurité IaC détectée(s) par Checkov.",
    ),
    (
        "Remediate Terraform / Kubernetes / Dockerfile misconfigurations.",
        "Corrigez les mauvaises configurations Terraform / Kubernetes / Dockerfile.",
    ),
    // Governance.
    (
        "Resolve blocking gate violations before deploying targets to production.",
        "Résolvez les violations bloquantes du gate avant de déployer les cibles en production.",
    ),
    (
        "All targets currently satisfy gate security policies.",
        "Toutes les cibles satisfont actuellement les politiques de sécurité du gate.",
    ),
    (
        "{}/{} monitored targets pass active Gate release policies.",
        "{}/{} cibles suivies passent les politiques de gate actives.",
    ),
    // The audit trail.
    (
        "The audit log's SHA-256 hash chain verifies intact: no entry was modified or removed selectively.",
        "La chaîne de hachage SHA-256 du journal d'audit est intacte : aucune entrée n'a été modifiée ni supprimée sélectivement.",
    ),
    (
        "Audit logs are continuously sealed and tamper-evident.",
        "Le journal d'audit est scellé en continu : toute altération y est détectable.",
    ),
    (
        "Audit log integrity check failed or tampering detected.",
        "La vérification d'intégrité du journal d'audit a échoué, ou une altération a été détectée.",
    ),
    (
        "Investigate audit log integrity anomaly immediately.",
        "Examinez immédiatement l'anomalie d'intégrité du journal d'audit.",
    ),
    // How much of the estate was looked at.
    (
        "Assessment covers {}/{} target(s) observed within {} days — ",
        "L'évaluation couvre {}/{} cible(s) observée(s) dans les {} derniers jours — ",
    ),
    (
        "{} target(s) have never been scanned",
        "{} cible(s) jamais analysée(s)",
    ),
    (
        "{} target(s) were last scanned more than {} days ago",
        "{} cible(s) analysée(s) pour la dernière fois il y a plus de {} jours",
    ),
    (
        "Scan the targets named above: a control cannot be evidenced on an estate it has not observed.",
        "Analysez les cibles nommées ci-dessus : un contrôle ne peut être démontré sur un parc qui n'a pas été observé.",
    ),
];

/// A detail or a guidance of the engine, in the reader's language: every template found in it replaced, its
/// numbers carried over, the rest — the joints, an unknown sentence — as it came.
#[must_use]
pub fn prose(lang: Lang, english: &str) -> String {
    if lang == Lang::En {
        return english.to_owned();
    }
    let mut out = String::with_capacity(english.len() + english.len() / 4);
    let mut rest = english;
    'scan: while !rest.is_empty() {
        for (en, fr) in TEMPLATES {
            if let Some((numbers, used)) = matches(en, rest) {
                out.push_str(&fill(fr, &numbers));
                rest = &rest[used..];
                continue 'scan;
            }
        }
        // Skip a whole number at once: a template opening on `{}` must not match the tail of "12".
        let step = if rest.starts_with(|c: char| c.is_ascii_digit()) {
            rest.find(|c: char| !c.is_ascii_digit())
                .unwrap_or(rest.len())
        } else {
            rest.chars().next().map_or(1, char::len_utf8)
        };
        out.push_str(&rest[..step]);
        rest = &rest[step..];
    }
    out
}

/// Whether `text` opens on `template`: its literal parts as written, each `{}` one or more digits. The numbers
/// found and how many bytes the match covers.
fn matches<'t>(template: &str, text: &'t str) -> Option<(Vec<&'t str>, usize)> {
    let mut numbers = Vec::new();
    let mut at = 0;
    let mut parts = template.split("{}").peekable();
    while let Some(literal) = parts.next() {
        if !text[at..].starts_with(literal) {
            return None;
        }
        at += literal.len();
        if parts.peek().is_some() {
            let digits = text[at..]
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(text.len() - at);
            if digits == 0 {
                return None;
            }
            numbers.push(&text[at..at + digits]);
            at += digits;
        }
    }
    Some((numbers, at))
}

/// The French template with its numbers put back, in order.
fn fill(template: &str, numbers: &[&str]) -> String {
    let mut out = String::with_capacity(template.len() + 8);
    let mut values = numbers.iter();
    let mut parts = template.split("{}").peekable();
    while let Some(literal) = parts.next() {
        out.push_str(literal);
        if parts.peek().is_some() {
            out.push_str(values.next().copied().unwrap_or_default());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use vectispire_domain::compliance::Framework;
    use vectispire_domain::compliance::engine::{
        PasswordAccounts, Platform, PostureInput, evaluate_all,
    };
    use vectispire_domain::compliance::framework::FrameworkExt;

    /// Words that only the engine's English uses: one of them left in a French line is a sentence no
    /// template caught.
    const ENGLISH: &[&str] = &[
        " the ",
        " detected",
        "target(s)",
        "Scan ",
        "Remediate ",
        "Maintain ",
        "configured",
        "Assessment",
        " is ",
        " are ",
        " must ",
        "Resolve ",
        "Apply ",
        "Set ",
        "Enable ",
        "Configure ",
        "Rotate ",
        "Keep ",
        "Continue ",
        "Investigate ",
        "Register ",
        "None of",
        "monitored",
        "findings",
        " and ",
    ];

    fn english_left(french: &str) -> Option<&'static str> {
        ENGLISH.iter().copied().find(|w| french.contains(w))
    }

    /// Every branch of the engine: empty, never scanned, stale, partly scanned, clean, dirty, each platform cap.
    fn estates() -> Vec<(PostureInput, Platform)> {
        let nothing = Platform {
            encryption_configured: false,
            external_kms: false,
            audit_mirror_configured: false,
            four_eyes_required: false,
            single_sign_on_configured: false,
            password_login_open: false,
            password_accounts: PasswordAccounts::default(),
        };
        let base = PostureInput {
            total_targets: 8,
            scanned_targets: 8,
            freshly_scanned_targets: 8,
            freshness_window_days: 30,
            gate_passing_targets: 8,
            targets_with_sbom: 8,
            audit_chain_valid: true,
            ..PostureInput::default()
        };
        let dirty = PostureInput {
            critical_issues: 12,
            high_issues: 9,
            kev_issues: 2,
            overdue_issues: 3,
            secret_issues: 4,
            sast_issues: 7,
            iac_issues: 5,
            gate_passing_targets: 1,
            targets_with_sbom: 3,
            audit_chain_valid: false,
            scanned_targets: 6,
            freshly_scanned_targets: 4,
            ..base
        };
        let secure = Platform {
            encryption_configured: true,
            audit_mirror_configured: true,
            four_eyes_required: true,
            single_sign_on_configured: true,
            ..nothing
        };
        let all_totp = Platform {
            single_sign_on_configured: false,
            password_accounts: PasswordAccounts {
                accounts: 5,
                without_second_factor: 0,
            },
            ..secure
        };
        let some_without = Platform {
            password_accounts: PasswordAccounts {
                accounts: 5,
                without_second_factor: 2,
            },
            ..all_totp
        };
        let door_open = Platform {
            password_login_open: true,
            ..secure
        };
        let mut out = Vec::new();
        for platform in [secure, nothing, all_totp, some_without, door_open] {
            for input in [
                base,
                dirty,
                PostureInput::default(),
                PostureInput {
                    scanned_targets: 0,
                    freshly_scanned_targets: 0,
                    ..base
                },
                PostureInput {
                    freshly_scanned_targets: 0,
                    ..base
                },
                PostureInput {
                    scanned_targets: 8,
                    freshly_scanned_targets: 5,
                    ..base
                },
            ] {
                out.push((input, platform));
            }
        }
        out
    }

    #[test]
    fn every_sentence_the_engine_writes_reads_in_french() {
        for (input, platform) in estates() {
            for evaluation in evaluate_all(&input, &platform) {
                for control in &evaluation.controls {
                    for english in [&control.details, &control.remediation_guidance] {
                        let french = prose(Lang::Fr, english);
                        assert_eq!(
                            english_left(&french),
                            None,
                            "left in English: {french}\nfrom: {english}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn the_numbers_are_carried_over_and_english_is_left_alone() {
        let english = "12 critical CVE(s) detected, 2 actively exploited CISA KEV vulnerability(ies). Assessment covers 4/8 target(s) observed within 30 days — 2 target(s) have never been scanned.";
        assert_eq!(
            prose(Lang::Fr, english),
            "12 CVE critique(s) détectée(s), 2 vulnérabilité(s) activement exploitée(s) du catalogue KEV de la CISA. L'évaluation couvre 4/8 cible(s) observée(s) dans les 30 derniers jours — 2 cible(s) jamais analysée(s)."
        );
        assert_eq!(prose(Lang::En, english), english);
        assert_eq!(prose(Lang::Fr, "Something new."), "Something new.");
    }

    #[test]
    fn every_control_has_its_french_name() {
        for framework in Framework::ALL {
            for control in framework.controls() {
                assert_ne!(
                    control_name(Lang::Fr, &control.id, &control.name),
                    control.name.as_ref(),
                    "{} has no French name",
                    control.id
                );
            }
        }
    }
}
