//! Every string of the interface, in English and in French — taken from the Angular interface's
//! `public/i18n/{en,fr}.json`, so the words a user knows do not change with the framework.
//!
//! **A key is an enum variant, and both languages are arms of one `match`**: a string added in
//! English and forgotten in French does not compile. Angular checked this with a spec over two
//! JSON files; here it is the type checker's.

/// Declares a vocabulary: an enum whose every word is written in English and in French, side by side, with
/// `get` choosing one and `ALL` listing them for the tests that walk them. **The one macro of the interface's
/// words** — each screen's vocabulary is an invocation, never a copy of it: eight copies had drifted apart
/// (one took doc comments, the others did not).
macro_rules! words {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident => $en:literal, $fr:literal; )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        $vis enum $name {
            $( $(#[$vmeta])* $variant ),+
        }

        impl $name {
            /// Every word, in declaration order.
            pub const ALL: &'static [Self] = &[$( Self::$variant ),+];

            #[must_use]
            pub const fn get(self, lang: $crate::i18n::Lang) -> &'static str {
                match (self, lang) {
                    $(
                        (Self::$variant, $crate::i18n::Lang::En) => $en,
                        (Self::$variant, $crate::i18n::Lang::Fr) => $fr,
                    )+
                }
            }
        }
    };
}

pub mod access;
pub mod approvals;
pub mod audit_operations;
pub mod checklists;
pub mod configuration;
pub mod coverage;
pub mod evidence;
pub mod exploration;
pub mod governance;
pub mod integrations;
pub mod issue_filters;
pub mod owasp;
pub mod posture;
pub mod scan_evidence;
pub mod setting_words;
pub mod shell;
pub mod triage_rules;
// Lot 4: projects, repositories, remediation, OWASP and exposure.
pub mod projects;

/// The interface's language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lang {
    #[default]
    En,
    Fr,
}

words! {
    /// A string of the interface. Its doc is the Angular key it came from.
    pub enum Text {
        /// `menu.compliance`
        MenuCompliance => "Compliance matrix", "Conformité réglementaire";
        /// `menu.soa`
        MenuSoa => "Statement of applicability", "Déclaration d'applicabilité";
        /// `compliance.title`
        ComplianceTitle => "Regulatory Compliance & Security Posture", "Conformité réglementaire & Posture de sécurité";
        /// `compliance.subtitle`
        ComplianceSubtitle => "Continuous assessment against NIS 2, DORA, ISO/IEC 27001, PCI-DSS, and EU CRA standards", "Évaluation continue selon les référentiels NIS 2, DORA, ISO/IEC 27001, PCI-DSS et EU CRA";
        /// `compliance.scope`
        ComplianceScope => "What is being assessed", "Périmètre d'évaluation";
        /// `compliance.global_view`
        ComplianceGlobalView => "Global view — the whole estate", "Vue globale — tout le parc";
        /// `compliance.error_load`
        ComplianceErrorLoad => "Failed to load the compliance summary.", "Échec du chargement de la synthèse de conformité.";
        /// `compliance.controls_breakdown`
        ComplianceControlsBreakdown => "Requirements & Controls Breakdown", "Détail des exigences et contrôles techniques";
        /// `compliance.matrix_by_target`
        ComplianceMatrixByTarget => "Compliance by target", "Matrice de Conformité par Dépôt / Conteneur";
        /// `compliance.matrix_by_target_help`
        ComplianceMatrixByTargetHelp => "Each monitored target's compliance score and gate verdict, side by side.", "Aperçu consolidé des scores de conformité et des portes de sécurité pour chaque cible suivie.";
        /// `compliance.mttr_overall`
        ComplianceMttrOverall => "Mean Time to Remediate (MTTR)", "Délai moyen de remédiation (MTTR)";
        /// `compliance.mttr_days`
        ComplianceMttrDays => "{{days}} d", "{{days}} j";
        /// `compliance.not_available`
        ComplianceNotAvailable => "N/A", "N/D";
        /// `compliance.mttr_resolved_other`
        ComplianceMttrResolved => "{{count}} resolved", "{{count}} résolus";
        /// `compliance.overdue_findings`
        ComplianceOverdueFindings => "Overdue findings", "Constats en retard";
        /// `compliance.gate_pass_rate`
        ComplianceGatePassRate => "Gate Compliance Rate", "Taux de conformité Gate";
        /// `compliance.gate_pass_targets`
        ComplianceGatePassTargets => "{{passing}}/{{total}} targets", "{{passing}}/{{total}} cibles";
        /// `compliance.coverage_freshness`
        ComplianceCoverageFreshness => "Coverage freshness", "Fraîcheur de couverture";
        /// `compliance.coverage_freshness_help`
        ComplianceCoverageFreshnessHelp => "targets observed within the window", "cibles observées dans la fenêtre";
        /// `compliance.open_issues`
        ComplianceOpenIssues => "Open issues", "Issues Ouvertes";
        /// `compliance.target`
        ComplianceTarget => "Target", "Cible";
        /// `compliance.gate`
        ComplianceGate => "Gate", "Porte de Sécurité";
        /// `compliance.global_score`
        ComplianceGlobalScore => "Overall score", "Score Global";
        /// `compliance.gate_passed`
        ComplianceGatePassed => "Passed", "Réussie";
        /// `compliance.gate_failed`
        ComplianceGateFailed => "Failed", "Échouée";
        /// `(new) compliance.gate_scanning`
        ComplianceGateScanning => "Scanning", "Analyse en cours";
        /// `compliance.coverage_never_observed`
        ComplianceNeverObserved => "never observed", "jamais observée";
        /// `compliance.control_guidance`
        ComplianceControlGuidance => "Guidance:", "Recommandation :";
        /// `(new) compliance.col_score`
        ComplianceColScore => "Score", "Score";
        /// `compliance.inspect`
        ComplianceInspect => "Inspect", "Inspecter";
        /// `soa.title`
        SoaTitle => "Statement of applicability", "Déclaration d'applicabilité";
        /// `soa.subtitle`
        SoaSubtitle => "What the organisation claims about each control, set against what the estate measures. The useful artefact is neither half: it is the line where the two disagree.", "Ce que l'organisme affirme de chaque contrôle, confronté à ce que le parc mesure. L'artefact utile n'est ni l'une ni l'autre : c'est la ligne où les deux divergent.";
        /// `soa.load_failed`
        SoaLoadFailed => "Could not load the statement of applicability.", "La déclaration d'applicabilité n'a pas pu être chargée.";
        /// `soa.column.control`
        SoaColumnControl => "Control", "Contrôle";
        /// `soa.column.declared`
        SoaColumnDeclared => "Declared", "Déclaré";
        /// `soa.column.measured`
        SoaColumnMeasured => "Measured", "Mesuré";
        /// `soa.column.divergence`
        SoaColumnDivergence => "Divergence", "Écart";
        /// `soa.column.owner`
        SoaColumnOwner => "Owner", "Responsable";
        /// `soa.column.action`
        SoaColumnAction => "Action", "Action";
        /// `soa.declared`
        SoaDeclared => "controls addressed", "contrôles traités";
        /// `soa.findings`
        SoaFindings => "findings", "constats";
        /// `soa.reviews_overdue`
        SoaReviewsOverdue => "reviews lapsed", "revues périmées";
        /// `soa.complete`
        SoaComplete => "every control addressed", "chaque contrôle traité";
        /// `soa.complete_yes`
        SoaCompleteYes => "Yes", "Oui";
        /// `soa.complete_no`
        SoaCompleteNo => "No", "Non";
        /// `soa.not_declared`
        SoaNotDeclared => "not declared", "non déclaré";
        /// `soa.review_lapsed`
        SoaReviewLapsed => "review lapsed", "revue périmée";
        /// `soa.overdue_title`
        SoaOverdueTitle => "Reviews overdue, across every framework", "Revues échues, tous référentiels confondus";
        /// `soa.overdue_since`
        SoaOverdueSince => "due since", "à revoir depuis le";
        /// `soa.declare`
        SoaDeclare => "Declare", "Déclarer";
        /// `soa.revise`
        SoaRevise => "Revise", "Réviser";
        /// `soa.declare_failed`
        SoaDeclareFailed => "The declaration was not recorded.", "La déclaration n'a pas été enregistrée.";
        /// `soa.incomplete_notice`
        SoaIncompleteNotice => "Clause 6.1.3 d asks for every Annex A control to be addressed — applicable or excluded. A control nobody has written a line for is a gap, not a blank.", "La clause 6.1.3 d demande que chaque contrôle de l'annexe A soit traité — applicable ou exclu. Un contrôle pour lequel personne n'a écrit de ligne est un manque, pas un blanc.";
        /// `soa.applicability.APPLICABLE`
        SoaApplicabilityApplicable => "Applicable", "Applicable";
        /// `soa.applicability.EXCLUDED`
        SoaApplicabilityExcluded => "Excluded", "Exclu";
        /// `soa.implementation.IMPLEMENTED`
        SoaImplementationImplemented => "Implemented", "En place";
        /// `soa.implementation.PARTIALLY_IMPLEMENTED`
        SoaImplementationPartiallyImplemented => "Partially implemented", "Partiellement en place";
        /// `soa.implementation.PLANNED`
        SoaImplementationPlanned => "Planned", "Prévu";
        /// `soa.implementation.NOT_IMPLEMENTED`
        SoaImplementationNotImplemented => "Not implemented", "Pas en place";
        /// `soa.evidence.VECTISPIRE`
        SoaEvidenceVectispire => "Evidenced here", "Preuve ici";
        /// `soa.evidence.EXTERNAL`
        SoaEvidenceExternal => "Evidenced elsewhere", "Preuve ailleurs";
        /// `soa.evidence.BOTH`
        SoaEvidenceBoth => "Evidenced here and elsewhere", "Preuve ici et ailleurs";
        /// `soa.measured.COMPLIANT`
        SoaMeasuredCompliant => "Compliant", "Conforme";
        /// `soa.measured.PARTIAL`
        SoaMeasuredPartial => "Partial", "Partiel";
        /// `soa.measured.NON_COMPLIANT`
        SoaMeasuredNonCompliant => "Non-compliant", "Non conforme";
        /// `soa.measured.NO_DATA`
        SoaMeasuredNoData => "No data", "Aucune donnée";
        /// `soa.divergence.CONTRADICTED`
        SoaDivergenceContradicted => "Contradicted", "Contredit";
        /// `soa.divergence.EXCLUDED_WITHOUT_JUSTIFICATION`
        SoaDivergenceExcludedWithoutJustification => "Exclusion unargued", "Exclusion non argumentée";
        /// `soa.divergence.UNDECLARED`
        SoaDivergenceUndeclared => "Not addressed", "Non traité";
        /// `soa.divergence.OVERSTATED`
        SoaDivergenceOverstated => "Overstated", "Surévalué";
        /// `soa.divergence.UNEVIDENCED`
        SoaDivergenceUnevidenced => "Not yet evidenced", "Pas encore étayé";
        /// `soa.divergence.UNDERSTATED`
        SoaDivergenceUnderstated => "Understated", "Sous-évalué";
        /// `soa.divergence.NOT_MEASURED_HERE`
        SoaDivergenceNotMeasuredHere => "Not measured here", "Non mesuré ici";
        /// `soa.divergence.NOT_APPLICABLE`
        SoaDivergenceNotApplicable => "Excluded", "Exclu";
        /// `soa.divergence.CONSISTENT`
        SoaDivergenceConsistent => "Consistent", "Cohérent";
        /// `soa.dialog.title`
        SoaDialogTitle => "Declare a control", "Déclarer un contrôle";
        /// `soa.dialog.applicability`
        SoaDialogApplicability => "Applicability", "Applicabilité";
        /// `soa.dialog.implementation`
        SoaDialogImplementation => "Implementation", "Mise en œuvre";
        /// `soa.dialog.evidence_source`
        SoaDialogEvidenceSource => "Where the evidence lives", "Où vit la preuve";
        /// `soa.dialog.evidence_help`
        SoaDialogEvidenceHelp => "Vectispire measures a slice of each control, never the whole of it. A control evidenced elsewhere is not judged against what is measured here.", "Vectispire mesure une tranche de chaque contrôle, jamais son entier. Un contrôle dont la preuve vit ailleurs n'est pas jugé contre ce qui est mesuré ici.";
        /// `soa.dialog.external_evidence`
        SoaDialogExternalEvidence => "Name the document, register or review", "Nommez le document, le registre ou la revue";
        /// `soa.dialog.justification`
        SoaDialogJustification => "Justification", "Justification";
        /// `soa.dialog.justification_required`
        SoaDialogJustificationRequired => "Required: clause 6.1.3 d does not accept an unargued exclusion.", "Obligatoire : la clause 6.1.3 d n'accepte pas une exclusion non argumentée.";
        /// `soa.dialog.owner`
        SoaDialogOwner => "Owner", "Responsable";
        /// `soa.dialog.review_due`
        SoaDialogReviewDue => "Review due", "Revue due le";
        /// `soa.dialog.record`
        SoaDialogRecord => "Record the declaration", "Enregistrer la déclaration";
        /// `auth.login_subtitle`
        AuthLoginSubtitle => "Application security analysis", "Analyse de sécurité applicative";
        /// `auth.username_label`
        AuthUsernameLabel => "Username", "Nom d'utilisateur";
        /// `auth.password_label`
        AuthPasswordLabel => "Password", "Mot de passe";
        /// `auth.signin_btn`
        AuthSigninBtn => "Sign in", "Se connecter";
        /// `auth.change_pw_title`
        AuthChangePwTitle => "Change your password", "Changement de mot de passe";
        /// `auth.temporary_pw_msg`
        AuthTemporaryPwMsg => "This account was created with a temporary password.", "Ce compte a été créé avec un mot de passe temporaire.";
        /// `auth.other_sessions_msg`
        AuthOtherSessionsMsg => "Your other sessions will be closed.", "Toutes vos autres sessions actives seront fermées.";
        /// `auth.current_pw_label`
        AuthCurrentPwLabel => "Current password", "Mot de passe actuel";
        /// `auth.next_pw_label`
        AuthNextPwLabel => "New password", "Nouveau mot de passe";
        /// `auth.confirm_pw_label`
        AuthConfirmPwLabel => "Confirmation", "Confirmation";
        /// `auth.min_length_msg`
        AuthMinLengthMsg => "At least 12 characters; not one of the most common passwords, nor your username or the product's name with only digits or symbols added.", "Au moins 12 caractères ; pas l'un des mots de passe les plus courants, ni votre nom d'utilisateur ou le nom du produit avec seulement des chiffres ou des symboles ajoutés.";
        /// `auth.change_pw_btn`
        AuthChangePwBtn => "Change the password", "Modifier le mot de passe";
        /// `auth.notfound_title`
        AuthNotfoundTitle => "Page not found", "Page non trouvée";
        /// `auth.notfound_desc`
        AuthNotfoundDesc => "This address matches no Vectispire screen.", "Cette adresse ne correspond à aucun écran Vectispire.";
        /// `auth.notfound_back_btn`
        AuthNotfoundBackBtn => "Back to the dashboard", "Retour au tableau de bord";
        /// `auth.error_confirmation_differs`
        AuthErrorConfirmationDiffers => "The new password and its confirmation differ.", "Le nouveau mot de passe et sa confirmation diffèrent.";
        /// `auth.error_server_unreachable`
        AuthErrorServerUnreachable => "Server unreachable. Check that Vectispire is running.", "Serveur injoignable. Vérifier que Vectispire est démarré.";
        /// `auth.error_invalid_credentials`
        AuthErrorInvalidCredentials => "Invalid credentials.", "Identifiants invalides.";
        /// `auth.error_server_busy`
        AuthErrorServerBusy => "The server is busy with other sign-ins. Try again in a moment.", "Le serveur est occupé par d'autres connexions. Réessayer dans un instant.";
        /// `auth.error_change_failed`
        AuthErrorChangeFailed => "The change failed.", "La modification a échoué.";
        /// `menu.dashboard`
        MenuDashboard => "Dashboard", "Tableau de bord";
        /// `menu.repositories`
        MenuRepositories => "Repositories", "Dépôts Git";
        /// `menu.audit_log`
        MenuAuditLog => "Audit log", "Journal d'audit";
        /// `topbar.sign_out`
        TopbarSignOut => "Sign out", "Déconnexion";
        /// `topbar.language`
        TopbarLanguage => "Language", "Langue";
        /// `audit_log.title`
        AuditLogTitle => "Tamper-evident audit log", "Journal d'audit à altération détectable";
        /// `audit_log.operation`
        AuditLogOperation => "Operation", "Opération";
        /// `audit_log.user`
        AuditLogUser => "User", "Utilisateur";
        /// `audit_log.col_timestamp`
        AuditLogColTimestamp => "Timestamp", "Horodatage";
        /// `audit_log.col_ip`
        AuditLogColIp => "IP address", "Adresse IP";
        /// `audit_log.empty`
        AuditLogEmpty => "No entry.", "Aucune entrée.";
        /// `audit_log.chain_broken`
        AuditLogChainBroken => "Chain broken.", "Chaîne rompue.";
        /// `audit_log.verifying`
        AuditLogVerifying => "Verifying the chain…", "Vérification de la chaîne…";
        /// `audit_log.error_load`
        AuditLogErrorLoad => "Could not load the log.", "Impossible de charger le journal.";
        /// `audit_log.chain_intact_one`
        AuditLogChainIntactOne => "Chain intact — {{count}} entry verified.", "Chaîne intègre — {{count}} entrée vérifiée.";
        /// `audit_log.chain_intact_other`
        AuditLogChainIntactOther => "Chain intact — {{count}} entries verified.", "Chaîne intègre — {{count}} entrées vérifiées.";
        /// `common.description`
        CommonDescription => "Description", "Description";
        /// `common.loading`
        CommonLoading => "Loading...", "Chargement...";
        /// `common.name`
        CommonName => "Name", "Nom";
        /// `common.status`
        CommonStatus => "Status", "Statut";
        /// `common.previous`
        CommonPrevious => "Previous", "Précédent";
        /// `common.next`
        CommonNext => "Next", "Suivant";
        /// `common.page_range`
        CommonPageRange => "{{from}}–{{to}} of {{total}}", "{{from}}–{{to}} sur {{total}}";
        /// `repositories.title`
        RepositoriesTitle => "Git Repositories", "Dépôts Git";
        /// `repositories.no_repo`
        RepositoriesNoRepo => "No monitored repository.", "Aucun dépôt surveillé.";
        /// `repositories.error_load`
        RepositoriesErrorLoad => "Could not load the repository list.", "Impossible de charger la liste des dépôts.";
        /// `repositories.branch`
        RepositoriesBranch => "Branch", "Branche";
        /// `repositories.url_label`
        RepositoriesUrlLabel => "Repository URL", "URL du dépôt";
        /// `menu.gate_policies`
        MenuGatePolicies => "Gate policies", "Politiques de gate";
        /// `gate_policies.title`
        GatePoliciesTitle => "Quality Gate Policies", "Politiques de Gate de sécurité";
        /// `gate_policies.subtitle`
        GatePoliciesSubtitle => "Define rules that determine whether a build or scan passes or fails.", "Définir les critères bloquants pour l'acceptation ou le rejet d'un build/scan.";
        /// `gate_policies.global_policy`
        GatePoliciesGlobalPolicy => "Global policy", "Politique globale";
        /// `gate_policies.repo_override`
        GatePoliciesRepoOverride => "Overrides", "Dérogations";
        /// `gate_policies.no_overrides`
        GatePoliciesNoOverrides => "No target has rules of its own; every one follows the policy above.", "Aucune cible n'a de règles propres ; toutes suivent la politique ci-dessus.";
        /// `gate_policies.builtin_title`
        GatePoliciesBuiltinTitle => "Built-in default", "Défaut intégré";
        /// `gate_policies.col_target`
        GatePoliciesColTarget => "Target", "Cible";
        /// `gate_policies.col_threshold`
        GatePoliciesColThreshold => "Threshold", "Seuil";
        /// `gate_policies.col_exploited`
        GatePoliciesColExploited => "Exploited", "Exploité";
        /// `gate_policies.col_fixable`
        GatePoliciesColFixable => "Fixable only", "Corrigeables seulement";
        /// `gate_policies.col_triaged`
        GatePoliciesColTriaged => "Triaged", "Triés";
        /// `gate_policies.col_model`
        GatePoliciesColModel => "Model review", "Revue du modèle";
        /// `gate_policies.col_plugins`
        GatePoliciesColPlugins => "Plugins", "Plugins";
        /// `gate_policies.col_unexamined`
        GatePoliciesColUnexamined => "Unexamined", "Non examinées";
        /// `gate_policies.counted`
        GatePoliciesCounted => "counted", "compté";
        /// `gate_policies.not_counted`
        GatePoliciesNotCounted => "not counted", "non compté";
        /// `gate_policies.fails_short`
        GatePoliciesFailsShort => "fails", "échec";
        /// `gate_policies.ignored`
        GatePoliciesIgnored => "ignored", "ignoré";
        /// `gate_policies.version_label`
        GatePoliciesVersionLabel => "version {{n}}", "version {{n}}";
        /// `gate_policies.set_by`
        GatePoliciesSetBy => "Set by {{who}} on {{when}}", "Posée par {{who}} le {{when}}";
        /// `gate_policies.error_load`
        GatePoliciesErrorLoad => "Could not load the gate policies.", "Impossible de charger les politiques de barrière.";
        /// `gate_policies.severity_rules.none`
        GatePoliciesSeverityRulesNone => "No severity rule — actively exploited only", "Aucune règle de gravité — activement exploités seulement";
        /// `gate_policies.severity_rules.critical`
        GatePoliciesSeverityRulesCritical => "Critical and above", "Critique et au-dessus";
        /// `gate_policies.severity_rules.high`
        GatePoliciesSeverityRulesHigh => "High and above", "Élevée et au-dessus";
        /// `gate_policies.severity_rules.medium`
        GatePoliciesSeverityRulesMedium => "Medium and above", "Moyenne et au-dessus";
        /// `gate_policies.severity_rules.low`
        GatePoliciesSeverityRulesLow => "Low and above", "Faible et au-dessus";
        /// `agents.error_name_required`
        AgentsErrorName => "Name is required.", "Le nom est obligatoire.";
        /// `agents.modal_title`
        AgentsModalTitle => "Declare an agent", "Déclarer un agent";
        /// `menu.agents`
        MenuAgents => "Agents", "Agents";
        /// `agents.agents_title`
        AgentsAgentsTitle => "Registered Execution Agents", "Agents d'analyse enregistrés";
        /// `agents.declare_btn`
        AgentsDeclareBtn => "Declare an agent", "Déclarer un agent";
        /// `agents.name_label`
        AgentsNameLabel => "Name", "Nom";
        /// `agents.name_placeholder`
        AgentsNamePlaceholder => "worker-eu-west-1", "worker-eu-west-1";
        /// `agents.desc_label`
        AgentsDescLabel => "Description", "Description";
        /// `agents.labels_label`
        AgentsLabelsLabel => "Labels", "Labels";
        /// `agents.labels_hint`
        AgentsLabelsHint => "Comma-separated. A target naming a label will be dispatched only to an agent that carries it.", "Séparés par des virgules. Une cible avec un label sera dispatchée uniquement vers un agent disposant de ce label.";
        /// `agents.concurrent_label`
        AgentsConcurrentLabel => "Concurrent scans", "Analyses simultanées";
        /// `agents.credentials`
        AgentsCredentials => "Credentials", "Identifiants";
        /// `agents.credentials_modes.local`
        AgentsCredentialsModesLocal => "Local keys", "Clés locales";
        /// `agents.credentials_modes.delegated`
        AgentsCredentialsModesDelegated => "Delegated keys", "Clés déléguées";
        /// `agents.no_agents`
        AgentsNoAgents => "No agent registered.", "Aucun agent enregistré.";
        /// `agents.disabled_badge`
        AgentsDisabledBadge => "Disabled", "Désactivé";
        /// `agents.silent_badge`
        AgentsSilentBadge => "Silent", "Inactif";
        /// `agents.never_announced`
        AgentsNeverAnnounced => "Never announced", "Jamais annoncé";
        /// `agents.seen_at`
        AgentsSeenAt => "Seen {{at}}", "Vu le {{at}}";
        /// `agents.sealing.sealed`
        AgentsSealingSealed => "Sealed end to end", "Scellé de bout en bout";
        /// `agents.sealing.withheld`
        AgentsSealingWithheld => "No verified sealing key: credentials withheld", "Aucune clé de scellement vérifiée : identifiants retenus";
        /// `agents.signing.attested`
        AgentsSigningAttested => "Results attested", "Résultats attestés";
        /// `agents.signing.unsigned`
        AgentsSigningUnsigned => "Results unsigned", "Résultats non signés";
        /// `agents.token_modal_title`
        AgentsTokenModalTitle => "Agent Credentials", "Identifiants de l'agent";
        /// `agents.token_modal_desc`
        AgentsTokenModalDesc => "Provide this bootstrap token to the remote agent daemon. It will not be shown again.", "Transmettez ce jeton d'initialisation au démon distant. Il ne sera plus réaffiché.";
        /// `agents.signing_key_title`
        AgentsSigningKeyTitle => "Result-signing key", "Clé de signature des résultats";
        /// `agents.signing_key_notice_before`
        AgentsSigningKeyNoticeBefore => "Put this in the agent's configuration as", "Placez-la dans la configuration de l'agent sous";
        /// `agents.signing_key_notice_after`
        AgentsSigningKeyNoticeAfter => ", then restart it. It is shown once and is not stored here. Until the agent has it, its results are refused.", ", puis redémarrez-le. Elle n'est affichée qu'une fois et n'est pas conservée ici. Tant que l'agent ne l'a pas, ses résultats sont refusés.";
        /// `agents.aria_disable`
        AgentsAriaDisable => "Disable {{name}}", "Désactiver {{name}}";
        /// `agents.aria_reenable`
        AgentsAriaReenable => "Re-enable {{name}}", "Réactiver {{name}}";
        /// `agents.aria_delete`
        AgentsAriaDelete => "Delete {{name}}", "Supprimer {{name}}";
        /// `agents.aria_require_signatures`
        AgentsAriaRequireSignatures => "Require signed results from {{name}}", "Exiger des résultats signés de {{name}}";
        /// `agents.aria_stop_requiring_signatures`
        AgentsAriaStopRequiringSignatures => "Stop requiring signed results from {{name}}", "Ne plus exiger de résultats signés de {{name}}";
        /// `agents.aria_reset_sealing`
        AgentsAriaResetSealing => "Forget the sealing key of {{name}}", "Oublier la clé de scellement de {{name}}";
        /// `agents.delete_confirm`
        AgentsDeleteConfirm => "Are you sure you want to delete this agent?", "Êtes-vous sûr de vouloir supprimer cet agent ?";
        /// `agents.error_load`
        AgentsErrorLoad => "Could not load the agent list.", "Impossible de charger la liste des agents.";
        /// `agents.error_operation`
        AgentsErrorOperation => "The operation failed.", "L'opération a échoué.";
        /// `agents.error_declare`
        AgentsErrorDeclare => "Could not declare the agent.", "Impossible de déclarer l'agent.";
        /// `agents.error_signing_key`
        AgentsErrorSigningKey => "Could not change the result-signing key.", "Impossible de modifier la clé de signature des résultats.";
        /// `agents.error_delete`
        AgentsErrorDelete => "Could not delete the agent.", "Impossible de supprimer l'agent.";
        /// `agents.machine`
        AgentsMachine => "Machine", "Machine";
        /// `agents.state`
        AgentsState => "State", "État";
        /// `agents.labels`
        AgentsLabels => "Labels", "Labels";
        /// `agents.running_of_max`
        AgentsRunningOfMax => "{{running}} running, {{max}} allowed at once", "{{running}} en cours, {{max}} autorisées en parallèle";
        /// `agents.status_idle`
        AgentsStatusIdle => "Idle", "Disponible";
        /// `agents.status_busy`
        AgentsStatusBusy => "Scanning", "En cours d'analyse";
        /// `menu.issues`
        MenuIssues => "Issues", "Vulnérabilités";
        /// `history.scans`
        HistoryScans => "Scans", "Analyses";
        /// `issues.title`
        IssuesTitle => "Vulnerability Issues", "Vulnérabilités";
        /// `issues.subtitle`
        IssuesSubtitle => "Continuous backlog triage and remediation tracking.", "Arbitrage continu du backlog et suivi de remédiation.";
        /// `issues.filter_state`
        IssuesFilterState => "State", "État";
        /// `issues.filter_severity`
        IssuesFilterSeverity => "Severity", "Gravité";
        /// `issues.filter_type`
        IssuesFilterType => "Finding Type", "Type de constat";
        /// `issues.col_type`
        IssuesColType => "Type", "Type";
        /// `issues.col_triage`
        IssuesColTriage => "Triage", "Triage";
        /// `issues.col_issue`
        IssuesColIssue => "Issue", "Constat";
        /// `issues.col_target`
        IssuesColTarget => "Target", "Cible";
        /// `issues.component`
        IssuesComponent => "Component", "Composant";
        /// `issues.col_history`
        IssuesColHistory => "History", "Historique";
        /// `issues.col_deadline`
        IssuesColDeadline => "Deadline", "Échéance";
        /// `issues.col_scan`
        IssuesColScan => "Scan", "Scan";
        /// `issues.col_when`
        IssuesColWhen => "When", "Quand";
        /// `issues.states.open`
        IssuesStatesOpen => "Open", "Ouvert";
        /// `issues.states.resolved`
        IssuesStatesResolved => "Resolved", "Résolu";
        /// `issues.states.all`
        IssuesStatesAll => "All", "Tous";
        /// `issues.search_placeholder`
        IssuesSearchPlaceholder => "Identifier, package, file", "Identifiant, paquet, fichier";
        /// `issues.search_label`
        IssuesSearchLabel => "Search the issues", "Rechercher dans les vulnérabilités";
        /// `issues.filter_kev_label`
        IssuesFilterKevLabel => "Actively exploited (KEV)", "Exploité activement (KEV)";
        /// `issues.filter_overdue`
        IssuesFilterOverdue => "Past its deadline", "Échéance dépassée";
        /// `issues.filter_unsettled`
        IssuesFilterUnsettled => "Hide settled triage", "Masquer le triage réglé";
        /// `issues.filter_unsettled_hint`
        IssuesFilterUnsettledHint => "Leaves out what was argued not affected or marked fixed — what the dashboard counts.", "Écarte ce qui a été jugé non affecté ou marqué corrigé — ce que compte le tableau de bord.";
        /// `issues.filter_direct`
        IssuesFilterDirect => "Declared dependencies only", "Dépendances déclarées uniquement";
        /// `issues.filter_direct_hint`
        IssuesFilterDirectHint => "Hides transitive ones — and, on a target with no dependency graph, everything: an issue whose nature is unknown is not a direct one.", "Masque les transitives — et, sur une cible sans graphe de dépendances, tout : un constat dont la nature est inconnue n'est pas un constat direct.";
        /// `issues.bulk_hint_decide`
        IssuesBulkHintDecide => "One decision, written to every selected issue — or to none of them.", "Une seule décision, inscrite sur chaque constat sélectionné — ou sur aucun.";
        /// `issues.bulk_hint_request`
        IssuesBulkHintRequest => "Your decision goes for approval: a security champion or a CISO will validate it.", "Votre décision part en approbation : un référent sécurité ou un CISO la validera.";
        /// `issues.reads_only`
        IssuesReadsOnly => "This account observes and does not decide — triage belongs to the teams that own the targets.", "Ce compte constate et ne décide pas — le triage appartient aux équipes qui portent les cibles.";
        /// Rust's own: the views offered as tabs over the backlog — predefined filters, the API keeps no saved view.
        IssuesViews => "Views", "Vues";
        IssuesViewOpen => "Open", "Ouverts";
        IssuesViewExploited => "Actively exploited", "Exploités activement";
        IssuesViewOverdue => "Past their deadline", "Hors délai";
        IssuesViewUnsettled => "To decide", "À trancher";
        IssuesViewResolved => "Resolved", "Résolus";
        IssuesViewAll => "All", "Tous";
        IssuesSeverityAny => "Any severity", "Toute sévérité";
        IssuesSelectedCount => "{{count}} selected", "{{count}} sélectionné(s)";
        IssuesClearSelection => "Clear the selection", "Vider la sélection";
        IssuesPreview => "Preview", "Aperçu";
        IssuesPreviewOf => "Preview {{name}}", "Aperçu de {{name}}";
        IssuesPreviewLabel => "Issue preview", "Aperçu du constat";
        IssuesPreviewClose => "Close the preview", "Fermer l'aperçu";
        IssuesOpenIssue => "Open the issue", "Ouvrir le constat";
        /// `issues.aria_select`
        IssuesAriaSelect => "Select {{name}}", "Sélectionner {{name}}";
        /// `issues.aria_select_page`
        IssuesAriaSelectPage => "Select every issue on this page", "Sélectionner tous les constats de cette page";
        /// `issues.this_issue`
        IssuesThisIssue => "this issue", "ce constat";
        /// `issues.kind_image`
        IssuesKindImage => "image", "image";
        /// `issues.kind_repository`
        IssuesKindRepository => "repository", "dépôt";
        /// `issues.seen_times`
        IssuesSeenTimes => "seen {{count}}×", "vu {{count}}×";
        /// `issues.seen_once`
        IssuesSeenOnce => "seen once", "vu une fois";
        /// `issues.seen_many`
        IssuesSeenMany => "seen {{count}} times", "vu {{count}} fois";
        /// `issues.triaged_by`
        IssuesTriagedBy => "by {{name}}", "par {{name}}";
        /// `issues.review_on`
        IssuesReviewOn => "review {{date}}", "réexamen le {{date}}";
        /// `issues.requested_status`
        IssuesRequestedStatus => "asks for: {{status}}", "demande : {{status}}";
        /// `issues.empty_filtered`
        IssuesEmptyFiltered => "No issue matches these filters.", "Aucun constat ne correspond à ces filtres.";
        /// `issues.triage_action`
        IssuesTriageAction => "Triage", "Trier";
        /// `issues.triage_request`
        IssuesTriageRequest => "Send for approval", "Envoyer pour approbation";
        /// `issues.sla_late_today`
        IssuesSlaLateToday => "late today", "en retard aujourd’hui";
        /// `issues.sla_late_one`
        IssuesSlaLateOne => "{{count}} day late", "{{count}} jour de retard";
        /// `issues.sla_late_many`
        IssuesSlaLateMany => "{{count}} days late", "{{count}} jours de retard";
        /// `issues.sla_due_today`
        IssuesSlaDueToday => "due today", "échéance aujourd’hui";
        /// `issues.sla_due_one`
        IssuesSlaDueOne => "due in {{count}} day", "échéance dans {{count}} jour";
        /// `issues.sla_due_many`
        IssuesSlaDueMany => "due in {{count}} days", "échéance dans {{count}} jours";
        /// `severities.critical`
        SeveritiesCritical => "Critical", "Critique";
        /// `severities.high`
        SeveritiesHigh => "High", "Élevée";
        /// `severities.medium`
        SeveritiesMedium => "Medium", "Moyenne";
        /// `severities.low`
        SeveritiesLow => "Low", "Faible";
        /// `severities.negligible`
        SeveritiesNegligible => "Negligible", "Négligeable";
        /// `severities.unknown`
        SeveritiesUnknown => "Unknown", "Inconnue";
        /// `issues.types.vulnerability`
        IssuesTypesVulnerability => "Vulnerability", "Vulnérabilité";
        /// `issues.types.secret`
        IssuesTypesSecret => "Exposed secret", "Secret exposé";
        /// `issues.types.iac`
        IssuesTypesIac => "Infrastructure configuration", "Configuration d'infrastructure";
        /// `issues.types.license`
        IssuesTypesLicense => "License", "Licence";
        /// `issues.types.eol`
        IssuesTypesEol => "End of life", "Fin de support";
        /// `issues.types.sast`
        IssuesTypesSast => "Vulnerable code", "Code vulnérable";
        /// `issues.types.quality`
        IssuesTypesQuality => "Code quality", "Qualité du code";
        /// `issues.types.plugin`
        IssuesTypesPlugin => "Plugin (analysed by Vectispire)", "Plugin (analysé par Vectispire)";
        /// `issues.types.imported`
        IssuesTypesImported => "Imported (declared by CI)", "Importé (déclaré par la CI)";
        /// `issues.types.ai_review`
        IssuesTypesAiReview => "Model review", "Revue du modèle";
        /// `issues.triage_status.under_review`
        IssuesTriageStatusUnderReview => "Under review", "En cours d'examen";
        /// `issues.triage_status.pending_approval`
        IssuesTriageStatusPendingApproval => "Pending approval", "En attente d'approbation";
        /// `issues.triage_status.affected`
        IssuesTriageStatusAffected => "Affected", "Affecté";
        /// `issues.triage_status.not_affected`
        IssuesTriageStatusNotAffected => "Not affected", "Non affecté";
        /// `issues.triage_status.will_not_fix`
        IssuesTriageStatusWillNotFix => "Will not fix — risk accepted", "Ne sera pas corrigé — risque accepté";
        /// `issues.triage_status.fixed`
        IssuesTriageStatusFixed => "Fixed", "Corrigé";
        /// `issues.vex.component_not_present`
        IssuesVexComponentNotPresent => "Component not present", "Composant absent";
        /// `issues.vex.vulnerable_code_not_present`
        IssuesVexVulnerableCodeNotPresent => "Vulnerable code not present", "Code vulnérable absent";
        /// `issues.vex.vulnerable_code_not_in_execute_path`
        IssuesVexVulnerableCodeNotInExecutePath => "Vulnerable code not in the execute path", "Code vulnérable hors du chemin d'exécution";
        /// `issues.vex.vulnerable_code_cannot_be_controlled_by_adversary`
        IssuesVexVulnerableCodeCannotBeControlledByAdversary => "Not controllable by an adversary", "Non contrôlable par un adversaire";
        /// `issues.vex.inline_mitigations_already_exist`
        IssuesVexInlineMitigationsAlreadyExist => "Inline mitigations already exist", "Des mesures d'atténuation existent déjà";
        /// `issues.triage_dialog_title`
        IssuesTriageDialogTitle => "Triage Vulnerability Issue", "Arbitrage de la vulnérabilité";
        /// `issues.triage_reason`
        IssuesTriageReason => "Justification Rationale", "Justification de la décision";
        /// `issues.choose`
        IssuesChoose => "Choose", "Choisir";
        /// `issues.justification_hint`
        IssuesJustificationHint => "Required by the VEX standard: without it the exported statement would carry no information.", "Exigée par le standard VEX : sans elle, la déclaration exportée ne porterait aucune information.";
        /// `issues.comment`
        IssuesComment => "Comment", "Commentaire";
        /// `issues.triage_expires`
        IssuesTriageExpires => "Review Expiry (Days)", "Échéance de réévaluation (jours)";
        /// `issues.expires_hint`
        IssuesExpiresHint => "A decision is a statement about a context, and contexts change. Leave empty to schedule no review.", "Une décision porte sur un contexte, et les contextes changent. Laissez vide pour ne programmer aucun réexamen.";
        /// `issues.will_not_fix_hint`
        IssuesWillNotFixHint => "Accepting a risk needs a review date, from 1 to 3650 days. It carries no VEX justification, and exports as affected, not as fixed.", "Accepter un risque demande une date de réexamen, de 1 à 3650 jours. Il ne porte aucune justification VEX, et s'exporte comme affecté, non comme corrigé.";
        /// `issues.triage_header_bulk_one`
        IssuesTriageHeaderBulkOne => "Triage {{count}} selected issue", "Trier {{count}} constat sélectionné";
        /// `issues.triage_header_bulk_other`
        IssuesTriageHeaderBulkOther => "Triage {{count}} selected issues", "Trier {{count}} constats sélectionnés";
        /// `issues.triage_header_single`
        IssuesTriageHeaderSingle => "Triage this issue", "Trier ce constat";
        /// `issues.triage_refused`
        IssuesTriageRefused => "The triage was refused.", "Le tri a été refusé.";
        /// `issues.bulk_triage_refused_one`
        IssuesBulkTriageRefusedOne => "The selected issue was not triaged: the batch is refused as a whole.", "Le constat sélectionné n’a pas été trié : le lot est refusé dans son ensemble.";
        /// `issues.bulk_triage_refused_other`
        IssuesBulkTriageRefusedOther => "None of the {{count}} selected issues were triaged: the batch is refused as a whole.", "Aucun des {{count}} constats sélectionnés n’a été trié : le lot est refusé dans son ensemble.";
        /// `issues.bulk_triage_not_visible`
        IssuesBulkTriageNotVisible => "One of them is no longer visible to you — reload the list and select again.", "L’un d’eux n’est plus visible pour ce compte — rechargez la liste et sélectionnez à nouveau.";
        /// `issues.triage_requested_hint`
        IssuesTriageRequestedHint => "This request asks for “{{status}}”. Grant it as asked, or turn it down — under review or affected — and record your own decision afterwards.", "Cette demande porte sur « {{status}} ». Accordez-la telle quelle, ou refusez-la — en cours d'examen ou affecté — puis enregistrez votre propre décision.";
        /// `common.cancel`
        CommonCancel => "Cancel", "Annuler";
        /// `common.save`
        CommonSave => "Save", "Enregistrer";
        /// `issues.back_to_issues`
        IssuesBackToIssues => "← Issues", "← Vulnérabilités";
        /// `issues.what_it_is`
        IssuesWhatItIs => "What it is", "Description du constat";
        /// `issues.location`
        IssuesLocation => "Location", "Emplacement";
        /// `issues.dependency`
        IssuesDependency => "Dependency", "Dépendance";
        /// `issues.declared_direct`
        IssuesDeclaredDirect => "declared by this project", "déclaré par ce projet (direct)";
        /// `issues.transitive_dep`
        IssuesTransitiveDep => "pulled in by something else", "importé par une autre dépendance (transitif)";
        /// `issues.cvss`
        IssuesCvss => "CVSS", "Score CVSS";
        IssuesColTool => "Tool", "Outil";
        IssuesFilterToolAny => "Every tool", "Tous les outils";
        IssuesDetectedBy => "Detected by", "Détecté par";
        IssuesScansSeen => "First seen by scan #{{first}}, last by scan #{{last}}", "Vue la première fois par le scan n° {{first}}, la dernière par le n° {{last}}";
        IssuesRemediationTitle => "Proposed remediation", "Remédiation proposée";
        IssuesRemediationShow => "Show the proposed remediation", "Afficher la remédiation proposée";
        IssuesRemediationLoading => "Reading the remediation…", "Lecture de la remédiation…";
        IssuesRemediationFailed => "The remediation could not be read:", "La remédiation n'a pas pu être lue :";
        IssuesAllData => "All the data (JSON)", "Toutes les données (JSON)";
        IssuesCopyJson => "Copy the JSON", "Copier le JSON";
        IssuesJsonCopied => "The JSON is in the clipboard.", "Le JSON est dans le presse-papiers.";
        IssuesJsonCopyRefused => "The browser refused the copy: select the block and copy it.", "Le navigateur a refusé la copie : sélectionnez le bloc et copiez-le.";
        ExportsOpen => "Export", "Exporter";
        ExportsAria => "Export the issues of {{name}}", "Exporter les issues de {{name}}";
        ExportsTitle => "Export the issues of {{name}}", "Exporter les issues de {{name}}";
        ExportsHint => "The complete exports carry, for each issue, the tool that reported it, its description, the proposed remediation and the whole triage history.", "Les exports complets portent, pour chaque issue, l'outil qui l'a signalée, sa description, la remédiation proposée et tout l'historique de triage.";
        ExportsLanguage => "Language", "Langue";
        ExportsWhich => "Issues", "Issues";
        ExportsCsv => "Complete CSV", "CSV complet";
        ExportsPdf => "Report (PDF)", "Rapport (PDF)";
        ExportsPreparing => "Preparing…", "Préparation…";
        ExportsSave => "Save {{file}}", "Enregistrer {{file}}";
        ExportsFailed => "The export failed:", "L'export a échoué :";
        ExportsClose => "Close", "Fermer";
        /// `repositories.sbom_*`: a repository's latest SBOM, from its row.
        SbomOpen => "SBOM", "SBOM";
        SbomAria => "Latest SBOM of {{name}}", "Dernier SBOM de {{name}}";
        SbomHeader => "Latest SBOM — {{name}}", "Dernier SBOM — {{name}}";
        SbomLooking => "Looking for the newest completed scan with an SBOM…", "Recherche du dernier scan terminé qui porte un SBOM…";
        SbomLookupFailed => "This repository's scans could not be read.", "Les scans de ce dépôt n'ont pas pu être lus.";
        SbomFrom => "From scan", "Issu du scan";
        SbomOlder => "The newest completed scan, #{{id}}, carries no SBOM: these documents come from an older scan.", "Le dernier scan terminé, n° {{id}}, ne porte aucun SBOM : ces documents viennent d'un scan plus ancien.";
        SbomNoCompleted => "This repository has no completed scan among its latest 50, so there is no SBOM to download yet. A pending, running or failed scan has none.", "Ce dépôt n'a aucun scan terminé parmi ses 50 derniers : il n'y a pas encore de SBOM à télécharger. Un scan en attente, en cours ou en échec n'en a pas.";
        SbomNoneOne => "The newest completed scan of this repository carries no SBOM: its inventory step produced none. Open that scan to see why.", "Le dernier scan terminé de ce dépôt ne porte aucun SBOM : son étape d'inventaire n'en a pas produit. Ouvrez ce scan pour en voir la raison.";
        SbomNoneOther => "None of the {{count}} newest completed scans of this repository carries an SBOM: their inventory step produced none. Open one of them to see why.", "Aucun des {{count}} derniers scans terminés de ce dépôt ne porte de SBOM : leur étape d'inventaire n'en a pas produit. Ouvrez l'un d'eux pour en voir la raison.";
        SbomSyft => "Download SBOM (Syft JSON)", "Télécharger le SBOM (JSON Syft)";
        SbomCycloneDx => "CycloneDX with VEX", "CycloneDX avec VEX";
        SbomDownloadFailed => "The download failed:", "Le téléchargement a échoué :";
        /// `issues.epss`
        IssuesEpss => "EPSS", "Score EPSS";
        /// `issues.cisa_kev_badge`
        IssuesCisaKevBadge => "Actively exploited (CISA KEV)", "Exploité activement (CISA KEV)";
        /// new, no Angular key: a finding the scanned source waived, reported rather than obeyed
        IssuesSuppressedInSource => "Suppressed in source — still open until someone triages it", "Supprimé dans le code source — reste ouvert jusqu'à ce que quelqu'un le trie";
        /// `issues.first_seen`
        IssuesFirstSeen => "First Seen", "Première détection";
        /// `issues.last_seen`
        IssuesLastSeen => "Last Seen", "Dernière détection";
        /// `issues.fix_none_published`
        IssuesFixNonePublished => "none published", "aucun correctif publié";
        /// `issues.detail_load_failed`
        IssuesDetailLoadFailed => "This issue could not be loaded.", "Ce constat n’a pas pu être chargé.";
        /// `issues.sightings_title`
        IssuesSightingsTitle => "Seen by", "Vu par";
        /// `issues.sightings_subtitle`
        IssuesSightingsSubtitle => "— which scan, on which version of the project", "— quel scan, sur quelle version du projet";
        /// `issues.sightings_empty`
        IssuesSightingsEmpty => "No sighting recorded.", "Aucune détection enregistrée.";
        /// `issues.ticket`
        IssuesTicket => "Ticket", "Ticket";
        /// `issues.ticket_none`
        IssuesTicketNone => "No ticket attached.", "Aucun ticket rattaché.";
        /// `issues.provenance`
        IssuesProvenance => "Provenance", "Provenance";
        /// `issues.provenance_plugin`
        IssuesProvenancePlugin => "Analysed by Vectispire: a plugin registered by the platform governor ran on a tree Vectispire cloned, under the scanners' confinement.", "Analysé par Vectispire : un plugin enregistré par le gouverneur de la plateforme s'est exécuté sur un arbre cloné par Vectispire, sous le confinement des scanners.";
        /// `issues.provenance_imported`
        IssuesProvenanceImported => "Declared by a CI: a SARIF report sent by a declared internal source with its integration key. Vectispire did not run this tool; the import, with the document's SHA-256, is in the repository's SARIF import history.", "Déclaré par une CI : un rapport SARIF envoyé par une source interne déclarée avec sa clé d'intégration. Vectispire n'a pas exécuté cet outil ; l'import, avec l'empreinte SHA-256 du document, figure dans l'historique des imports SARIF du dépôt.";
        /// `history.branch`
        HistoryBranch => "Branch", "Branche";
        /// `history.version`
        HistoryVersion => "Version", "Version";
        /// `history.decisions`
        HistoryDecisions => "Decisions", "Décisions";
        /// `history.triage`
        HistoryTriage => "Triage", "Arbitrage";
        /// `history.by`
        HistoryBy => "by", "par";
        /// `history.expired_auto`
        HistoryExpiredAuto => "expired automatically", "expiré automatiquement";
        /// `history.reopened`
        HistoryReopened => "reopened — found again by a scan or an import", "rouvert — retrouvé par une analyse ou un import";
        /// `history.no_decision_recorded`
        HistoryNoDecisionRecorded => "no decision recorded", "aucune décision enregistrée";
        /// `history.unknown_version`
        HistoryUnknownVersion => "unknown", "inconnue";
        /// `dashboard.recent_scans`
        DashboardRecentScans => "Recent scans", "Dernières analyses";
        /// `dashboard.no_scans_run`
        DashboardNoScansRun => "No scan has been run yet.", "Aucune analyse exécutée pour le moment.";
        /// `scans.scan_title`
        ScansScanTitle => "Scan", "Analyse";
        /// `scans.issues`
        ScansIssues => "Issues", "Issues";
        /// `scans.new_issues`
        ScansNewIssues => "New issues", "Nouvelles issues";
        /// `scans.resolved_issues`
        ScansResolvedIssues => "Resolved issues", "Issues résolues";
        /// `scans.state`
        ScansState => "State", "État";
        /// `scans.status_queued`
        ScansStatusQueued => "Queued", "En attente";
        /// `scans.status_running`
        ScansStatusRunning => "Scanning", "En cours d'analyse";
        /// `scans.status_completed`
        ScansStatusCompleted => "Completed", "Terminé";
        /// `scans.status_failed`
        ScansStatusFailed => "Failed", "Échoué";
        /// `scans.status_cancelled`
        ScansStatusCancelled => "Cancelled", "Annulé";
        /// `scans.retry_at`
        ScansRetryAt => "Its last attempt could not run: the next may start at {{time}}.", "Sa dernière tentative n'a pas pu s'exécuter : la suivante peut démarrer à {{time}}.";
        /// `scans.error_not_found`
        ScansErrorNotFound => "This scan does not exist.", "Cette analyse n'existe pas.";
        /// `scans.error_load`
        ScansErrorLoad => "Could not load this scan.", "Impossible de charger cette analyse.";
        /// `scans.findings_title`
        ScansFindingsTitle => "Occurrences in this scan", "Occurrences dans ce scan";
        /// `scans.findings_subtitle`
        ScansFindingsSubtitle => "— one row per place a tool reported, so an issue found in several places has several rows; what this scan observed, not the target's backlog", "— une ligne par endroit signalé par un outil, si bien qu'une issue trouvée à plusieurs endroits a plusieurs lignes ; ce que ce scan a observé, et non le backlog de la cible";
        /// `scans.col_identifier`
        ScansColIdentifier => "Identifier", "Identifiant";
        /// `scans.findings_truncated`
        ScansFindingsTruncated => "{{total}} occurrences in total; the first {{shown}} are shown.", "{{total}} occurrences au total ; les {{shown}} premières sont affichées.";
        /// `scans.fixed_in`
        ScansFixedIn => "fixed in {{versions}}", "corrigé en {{versions}}";
        /// `scans.examined_title`
        ScansExaminedTitle => "What this scan examined", "Ce que ce scan a examiné";
        /// `scans.examined_explain`
        ScansExaminedExplain => "A step that produced examined the tree: a type with no finding here was looked for and not found, and its open issues on this target were resolved. A step that did not produce did not look — it failed, or this scan did not run it — and its issues were left as they were. Plugins are listed below, in their own three states.", "Une étape qui a produit a examiné l'arbre : un type sans constat ici a été recherché et non trouvé, et ses issues ouvertes sur cette cible ont été résolues. Une étape qui n'a pas produit n'a pas regardé — elle a échoué, ou ce scan ne l'a pas lancée — et ses issues sont restées en l'état. Les plugins sont listés plus bas, dans leurs trois états.";
        /// `scans.examined_steps`
        ScansExaminedSteps => "Examined", "Examiné";
        /// `scans.not_examined_steps`
        ScansNotExaminedSteps => "Not examined", "Non examiné";
        /// `scans.examined_none`
        ScansExaminedNone => "No step examined the tree in this scan.", "Aucune étape n'a examiné l'arbre dans ce scan.";
        /// `scans.examined_unrecorded`
        ScansExaminedUnrecorded => "Not recorded: this scan predates the version that records which steps examined the tree. The next scan of this target records it.", "Non enregistré : ce scan est antérieur à la version qui enregistre les étapes ayant examiné l'arbre. Le prochain scan de cette cible l'enregistrera.";
        /// `scans.plugins_title`
        ScansPluginsTitle => "Plugins", "Plugins";
        /// `scans.plugins_explain`
        ScansPluginsExplain => "Not applicable is not a failure: none of the plugin's languages is in this tree, it was not started, and its issues are left as they were. Absent is a failure: the plugin should have run and gave no usable report; its issues are left as they were and the scan lists the failure. Refused is a failure too: the executor would not start the plugin — its image is not signed and no waiver covers it, or the signer it declares did not verify it.", "Non applicable n'est pas un échec : aucun des langages du plugin n'est présent dans cet arbre, il n'a pas été lancé, et ses issues restent en l'état. Absent est un échec : le plugin aurait dû s'exécuter et n'a rendu aucun rapport exploitable ; ses issues restent en l'état et le scan signale l'échec. Refusé est aussi un échec : l’exécuteur n’a pas démarré le plugin — son image n’est pas signée et aucune dérogation ne le couvre, ou le signataire déclaré ne l’a pas vérifiée.";
        /// `scans.plugin_state.produced`
        ScansPluginStateProduced => "Produced", "Produit";
        /// `scans.plugin_state.not_applicable`
        ScansPluginStateNotApplicable => "Not applicable", "Non applicable";
        /// `scans.plugin_state.absent`
        ScansPluginStateAbsent => "Absent — failed", "Absent — échec";
        /// `scans.plugin_state.refused`
        ScansPluginStateRefused => "Refused", "Refusé";
        /// `scans.plugin_findings_one`
        ScansPluginFindingsOne => "{{count}} finding in its report", "{{count}} constat dans son rapport";
        /// `scans.plugin_findings_other`
        ScansPluginFindingsOther => "{{count}} findings in its report", "{{count}} constats dans son rapport";
        /// `scans.plugin_not_applicable_detail`
        ScansPluginNotApplicableDetail => "looked for {{languages}}, none present", "cherchait {{languages}}, aucun présent";
        /// `scans.plugin_absent_no_reason`
        ScansPluginAbsentNoReason => "no usable report, no reason recorded", "aucun rapport exploitable, aucune raison enregistrée";
        /// `scans.plugin_refused_no_reason`
        ScansPluginRefusedNoReason => "not started, no reason recorded", "non démarré, aucune raison enregistrée";
        /// `scans.reported_by`
        ScansReportedBy => "reported by {{tool}}", "signalé par {{tool}}";
        /// `scans.download_sbom`
        ScansDownloadSbom => "Download SBOM", "Télécharger le SBOM";
        /// `quality.no_finding`
        QualityNoFinding => "No finding.", "Aucun constat.";
        /// new, no Angular key
        AdminFederated => "Signs in through the identity provider", "Se connecte par le fournisseur d'identité";
        /// new, no Angular key
        AdminOtherGrants => "Other grants", "Autres accès";
        /// new, no Angular key
        AdminProjectId => "Project id", "Identifiant du projet";
        /// new, no Angular key
        AdminScimManaged => "Written by the SCIM directory", "Écrit par l'annuaire SCIM";
        /// new, no Angular key
        AdminSecondFactorEnrolled => "Second factor enrolled", "Second facteur enrôlé";
        /// `api_keys.aria_revoke`
        ApiKeysAriaRevoke => "Revoke {{name}}", "Révoquer {{name}}";
        /// `api_keys.delete_confirm`
        ApiKeysDeleteConfirm => "Are you sure you want to revoke this API key?", "Êtes-vous sûr de vouloir révoquer cette clé API ?";
        /// `api_keys.error_issue`
        ApiKeysErrorIssue => "Could not issue this key.", "Impossible d'émettre cette clé.";
        /// `api_keys.error_load`
        ApiKeysErrorLoad => "Could not load the key list.", "Impossible de charger la liste des clés.";
        /// `api_keys.error_revoke`
        ApiKeysErrorRevoke => "The revocation failed.", "La révocation a échoué.";
        /// `api_keys.expiration`
        ApiKeysExpiration => "Expiration", "Expiration";
        /// `api_keys.expired_badge`
        ApiKeysExpiredBadge => "Expired", "Expirée";
        /// `api_keys.expires_label`
        ApiKeysExpiresLabel => "Expires in (days)", "Expire dans (jours)";
        /// `api_keys.issue_btn`
        ApiKeysIssueBtn => "Issue a key", "Émettre une clé";
        /// `api_keys.last_used`
        ApiKeysLastUsed => "Last used", "Dernière utilisation";
        /// `api_keys.modal_title`
        ApiKeysModalTitle => "Issue an API key", "Émettre une clé API";
        /// `api_keys.name`
        ApiKeysName => "Name", "Nom";
        /// `api_keys.name_label`
        ApiKeysNameLabel => "Name", "Nom";
        /// `api_keys.name_placeholder`
        ApiKeysNamePlaceholder => "ci-gitlab-runner", "ci-gitlab-runner";
        /// `api_keys.never`
        ApiKeysNever => "Never", "Jamais";
        /// `api_keys.no_keys`
        ApiKeysNoKeys => "No API key issued yet.", "Aucune clé API émise pour le moment.";
        /// `api_keys.no_owner`
        ApiKeysNoOwner => "No account — inactive", "Aucun compte — inactive";
        /// `api_keys.owner`
        ApiKeysOwner => "Acts for", "Agit pour";
        /// `api_keys.prefix`
        ApiKeysPrefix => "Prefix", "Préfixe";
        /// `api_keys.scopes`
        ApiKeysScopes => "Scopes", "Portées (Scopes)";
        /// `api_keys.scopes_label`
        ApiKeysScopesLabel => "Scopes", "Permissions";
        /// `api_keys.scopes_list.agent`
        ApiKeysScopesListAgent => "Agent", "Agent";
        /// `api_keys.scopes_list.agent_hint`
        ApiKeysScopesListAgentHint => "Claim and run scans. This scope executes code: grant it only to an agent.", "Réclamer et exécuter des scans. Cette portée exécute du code : ne l'accordez qu'à un agent.";
        /// `api_keys.scopes_list.export`
        ApiKeysScopesListExport => "Export", "Export";
        /// `api_keys.scopes_list.export_hint`
        ApiKeysScopesListExportHint => "Retrieve SARIF, OpenVEX, SBOM.", "Récupérer SARIF, OpenVEX, SBOM.";
        /// `api_keys.scopes_list.read`
        ApiKeysScopesListRead => "Read", "Lecture";
        /// `api_keys.scopes_list.read_hint`
        ApiKeysScopesListReadHint => "View findings, scans and reports.", "Consulter les constats, les scans et les rapports.";
        /// `api_keys.scopes_list.report_import`
        ApiKeysScopesListReportImport => "Report import", "Import de rapports";
        /// `api_keys.scopes_list.report_import_hint`
        ApiKeysScopesListReportImportHint => "Deposit an internal pipeline's coverage or test report, or its build's SBOM, for a repository — a figure or a component a checklist reads, never a finding. Never granted by default, and not enough on its own: the platform governor must also declare this key as a source delivering coverage, test reports or SBOMs, bound to one project or repository. Issue it from an account that can act — not an auditor.", "Déposer le rapport de couverture ou de tests d'un pipeline interne, ou le SBOM de son build, pour un dépôt — un chiffre ou un composant qu'une checklist lit, jamais un constat. Jamais accordé par défaut, et insuffisant seul : le gouverneur de la plateforme doit aussi déclarer cette clé comme source livrant de la couverture, des rapports de tests ou des SBOM, liée à un projet ou à un dépôt. Émettez-la depuis un compte qui peut agir — pas un auditeur.";
        /// `api_keys.scopes_list.sarif_import`
        ApiKeysScopesListSarifImport => "SARIF import", "Import SARIF";
        /// `api_keys.scopes_list.sarif_import_hint`
        ApiKeysScopesListSarifImportHint => "Deposit an internal tool's SARIF report into a repository's backlog. Never granted by default, and not enough on its own: the platform governor must also declare this key as a SARIF source, bound to one project or repository. Issue it from an account that can act — not an auditor.", "Déposer le rapport SARIF d'un outil interne dans le backlog d'un dépôt. Jamais accordé par défaut, et insuffisant seul : le gouverneur de la plateforme doit aussi déclarer cette clé comme source SARIF, liée à un projet ou à un dépôt. Émettez-la depuis un compte qui peut agir — pas un auditeur.";
        /// `api_keys.scopes_list.scan`
        ApiKeysScopesListScan => "Trigger a scan", "Déclencher un scan";
        /// `api_keys.scopes_list.scan_hint`
        ApiKeysScopesListScanHint => "Queue a scan on an existing target.", "Mettre en file un scan sur une cible existante.";
        /// `api_keys.subtitle`
        ApiKeysSubtitle => "The keys that authenticate automated calls.", "Jetons d'authentification programmatique pour pipelines CI/CD et scanners externes.";
        /// `api_keys.target`
        ApiKeysTarget => "Target", "Cible";
        /// `api_keys.target_all`
        ApiKeysTargetAll => "All targets", "Toutes les cibles";
        /// `api_keys.target_container_prefix`
        ApiKeysTargetContainerPrefix => "Container", "Conteneur";
        /// `api_keys.target_label`
        ApiKeysTargetLabel => "Target restriction (optional)", "Restriction de cible (optionnel)";
        /// `api_keys.target_repository_prefix`
        ApiKeysTargetRepositoryPrefix => "Repository", "Dépôt";
        /// `api_keys.title`
        ApiKeysTitle => "API keys", "Clés API";
        /// `api_keys.token_modal_desc`
        ApiKeysTokenModalDesc => "Save this token now. For security reasons, it cannot be viewed again.", "Conservez précieusement ce jeton. Pour des raisons de sécurité, il ne pourra plus jamais être affiché.";
        /// `api_keys.token_modal_title`
        ApiKeysTokenModalTitle => "API Key Created", "Clé API générée";
        /// `common.actions`
        CommonActions => "Actions", "Actions";
        /// `common.active`
        CommonActive => "Active", "Actif";
        /// `common.add`
        CommonAdd => "Add", "Ajouter";
        /// `common.close`
        CommonClose => "Close", "Fermer";
        /// `common.confirm`
        CommonConfirm => "Confirm", "Confirmer";
        /// `common.delete`
        CommonDelete => "Delete", "Supprimer";
        /// `common.disabled`
        CommonDisabled => "Disabled", "Désactivé";
        /// `common.optional`
        CommonOptional => "optional", "optionnel";
        /// `menu.api_keys`
        MenuApiKeys => "API keys", "Clés API";
        /// `menu.sarif_sources`
        MenuSarifSources => "Declared sources", "Sources déclarées";
        /// `menu.teams`
        MenuTeams => "Teams", "Équipes";
        /// `menu.users`
        MenuUsers => "Users", "Utilisateurs";
        /// `roles.admin`
        RolesAdmin => "Administrator", "Administrateur";
        /// `roles.auditor`
        RolesAuditor => "Auditor (read-only)", "Auditeur (lecture seule)";
        /// Vectispire 2's own: the audit trail and nothing else.
        RolesAuditReader => "Audit log reader", "Lecteur du journal d'audit";
        /// `roles.ciso`
        RolesCiso => "CISO / Security Lead", "Responsable Sécurité / CISO";
        /// `roles.security_champion`
        RolesSecurityChampion => "Security Champion", "Référent sécurité";
        /// `roles.superuser`
        RolesSuperuser => "Superuser", "Super-administrateur";
        /// `roles.user`
        RolesUser => "User", "Utilisateur";
        /// `sarif_sources.aria_remove`
        SarifSourcesAriaRemove => "Remove source {{slug}}", "Retirer la source {{slug}}";
        /// `sarif_sources.col_declared`
        SarifSourcesColDeclared => "Declared", "Déclarée";
        /// `sarif_sources.col_key`
        SarifSourcesColKey => "Integration key", "Clé d'intégration";
        /// `sarif_sources.col_kinds`
        SarifSourcesColKinds => "Delivers", "Livre";
        /// `sarif_sources.col_scope`
        SarifSourcesColScope => "Scope", "Portée";
        /// `sarif_sources.col_slug`
        SarifSourcesColSlug => "Slug", "Identifiant";
        /// `sarif_sources.col_state`
        SarifSourcesColState => "State", "État";
        /// `sarif_sources.col_tools`
        SarifSourcesColTools => "Tools", "Outils";
        /// `sarif_sources.declare_btn`
        SarifSourcesDeclareBtn => "Declare a source", "Déclarer une source";
        /// `sarif_sources.declared_notice`
        SarifSourcesDeclaredNotice => "{{slug}} declared.", "{{slug}} déclarée.";
        /// `sarif_sources.disable_btn`
        SarifSourcesDisableBtn => "Disable", "Désactiver";
        /// `sarif_sources.disabled`
        SarifSourcesDisabled => "Disabled", "Désactivée";
        /// `sarif_sources.enable_btn`
        SarifSourcesEnableBtn => "Enable", "Activer";
        /// `sarif_sources.enabled`
        SarifSourcesEnabled => "Enabled", "Activée";
        /// `sarif_sources.error_change`
        SarifSourcesErrorChange => "The source could not be changed.", "La source n'a pas pu être modifiée.";
        /// `sarif_sources.error_declare`
        SarifSourcesErrorDeclare => "The source could not be declared.", "La source n'a pas pu être déclarée.";
        /// `sarif_sources.error_load`
        SarifSourcesErrorLoad => "Could not load the declared sources.", "Impossible de charger les sources déclarées.";
        /// `sarif_sources.field_name`
        SarifSourcesFieldName => "Name", "Nom";
        /// `sarif_sources.header_declare`
        SarifSourcesHeaderDeclare => "Declare a source", "Déclarer une source";
        /// `sarif_sources.header_remove`
        SarifSourcesHeaderRemove => "Remove the source", "Retirer la source";
        /// `sarif_sources.internal_only`
        SarifSourcesInternalOnly => "Declare only a producer inside the organisation, which already has the code. For SARIF, the tool list is compared with each run's tool.driver.name: a report from any other tool is refused.", "Ne déclarez qu'un producteur interne à l'organisation, qui a déjà le code. Pour le SARIF, la liste d'outils est comparée au tool.driver.name de chaque run : un rapport d'un autre outil est refusé.";
        /// `sarif_sources.key_hint`
        SarifSourcesKeyHint => "One key, one source: the key names the source when it uploads.", "Une clé, une source : la clé désigne la source lorsqu'elle envoie.";
        /// `sarif_sources.key_placeholder`
        SarifSourcesKeyPlaceholder => "Choose a key holding the scopes the chosen kinds need", "Choisir une clé portant les portées des types choisis";
        /// `sarif_sources.key_revoked`
        SarifSourcesKeyRevoked => "Key revoked", "Clé révoquée";
        /// `sarif_sources.kind_coverage`
        SarifSourcesKindCoverage => "Coverage", "Couverture";
        /// `sarif_sources.kind_sarif`
        SarifSourcesKindSarif => "SARIF", "SARIF";
        /// `sarif_sources.kind_sbom`
        SarifSourcesKindSbom => "Build SBOMs", "SBOM de build";
        /// `sarif_sources.kind_test_report`
        SarifSourcesKindTestReport => "Test reports", "Rapports de tests";
        /// `sarif_sources.kinds_hint`
        SarifSourcesKindsHint => "SARIF needs a key holding sarif_import and the tools it may deliver; coverage, test reports and build SBOMs need report_import — figures and components a checklist and the inventory read, never findings.", "Le SARIF exige une clé portant sarif_import et les outils qu'elle peut livrer ; la couverture, les rapports de tests et les SBOM de build exigent report_import — des chiffres et des composants que lisent une checklist et l'inventaire, jamais des constats.";
        /// `sarif_sources.no_key`
        SarifSourcesNoKey => "No usable key holds the scopes the chosen kinds need — sarif_import for SARIF, report_import for coverage, test reports and build SBOMs. Issue one on the API keys screen, from an account that can act.", "Aucune clé utilisable ne porte les portées qu'exigent les types choisis — sarif_import pour le SARIF, report_import pour la couverture, les rapports de tests et les SBOM de build. Émettez-en une sur l'écran des clés d'API, depuis un compte qui peut agir.";
        /// `sarif_sources.no_kind`
        SarifSourcesNoKind => "Choose at least one kind of report.", "Choisissez au moins un type de rapport.";
        /// `sarif_sources.none`
        SarifSourcesNone => "No source declared.", "Aucune source déclarée.";
        /// `sarif_sources.remove_consequence`
        SarifSourcesRemoveConsequence => "{{slug}} will no longer be able to import. What it imported stays — issues, coverage and test reports — and keeps {{slug}} as its source.", "{{slug}} ne pourra plus importer. Ce qu'elle a importé reste — constats, couverture et rapports de tests — et garde {{slug}} comme source.";
        /// `sarif_sources.removed_notice`
        SarifSourcesRemovedNotice => "{{slug}} removed.", "{{slug}} retirée.";
        /// `sarif_sources.scope_hint`
        SarifSourcesScopeHint => "Exactly one scope — a project or a repository, never the whole estate.", "Exactement une portée — un projet ou un dépôt, jamais tout le parc.";
        /// `sarif_sources.scope_placeholder`
        SarifSourcesScopePlaceholder => "Choose", "Choisir";
        /// `sarif_sources.scope_project`
        SarifSourcesScopeProject => "Project", "Projet";
        /// `sarif_sources.scope_project_named`
        SarifSourcesScopeProjectNamed => "Project {{name}}", "Projet {{name}}";
        /// `sarif_sources.scope_repository`
        SarifSourcesScopeRepository => "Repository", "Dépôt";
        /// `sarif_sources.scope_repository_named`
        SarifSourcesScopeRepositoryNamed => "Repository {{name}}", "Dépôt {{name}}";
        /// `sarif_sources.slug_hint`
        SarifSourcesSlugHint => "Part of every imported issue's identity: name the producer, not the key. Declaring the same slug again with a new key continues the same backlog.", "Fait partie de l'identité de chaque issue importée : nommez le producteur, pas la clé. Redéclarer le même identifiant avec une nouvelle clé prolonge le même backlog.";
        /// `sarif_sources.slug_placeholder`
        SarifSourcesSlugPlaceholder => "payments-ci", "payments-ci";
        /// `sarif_sources.subtitle`
        SarifSourcesSubtitle => "The internal tools allowed to deposit reports for a repository — SARIF into its backlog, coverage and test reports as figures a checklist reads. An on-premise SonarQube, your own CI; never a hosted service outside the organisation. Only the platform governor declares one.", "Les outils internes autorisés à déposer des rapports pour un dépôt — du SARIF dans son backlog, de la couverture et des rapports de tests comme chiffres qu'une checklist lit. Un SonarQube sur site, votre propre CI ; jamais un service hébergé hors de l'organisation. Seul le gouverneur de la plateforme en déclare une.";
        /// `sarif_sources.title`
        SarifSourcesTitle => "Declared sources", "Sources déclarées";
        /// `sarif_sources.tools_hint`
        SarifSourcesToolsHint => "Separated by commas, compared without regard to case.", "Séparés par des virgules, comparés sans tenir compte de la casse.";
        /// `sarif_sources.tools_placeholder`
        SarifSourcesToolsPlaceholder => "Semgrep OSS, SonarQube", "Semgrep OSS, SonarQube";
        /// `sarif_sources.upload_hint`
        SarifSourcesUploadHint => "A source uploads with its key — SARIF to POST /api/v1/repositories/{id}/sarif-imports, coverage to …/coverage-imports, test reports to …/test-report-imports; a session cannot import.", "Une source dépose avec sa clé — le SARIF par POST /api/v1/repositories/{id}/sarif-imports, la couverture par …/coverage-imports, les rapports de tests par …/test-report-imports ; une session ne peut pas importer.";
        /// `teams.access`
        TeamsAccess => "Access", "Accès";
        /// `teams.aria_delete`
        TeamsAriaDelete => "Delete {{name}}", "Supprimer {{name}}";
        /// `teams.aria_rename`
        TeamsAriaRename => "Rename {{name}}", "Renommer {{name}}";
        /// `teams.col_members`
        TeamsColMembers => "Members", "Membres";
        /// `teams.col_notifications`
        TeamsColNotifications => "Notifications", "Notifications";
        /// `teams.col_targets`
        TeamsColTargets => "Targets", "Cibles";
        /// `teams.col_team`
        TeamsColTeam => "Team", "Équipe";
        /// `teams.create_team`
        TeamsCreateTeam => "Create Team", "Créer une équipe";
        /// `teams.delete_consequence_one`
        TeamsDeleteConsequenceOne => "and its access go together: its {{count}} member immediately loses {{targets}}, unless something else grants that access.", "et ses accès disparaissent ensemble : {{count}} membre perd immédiatement l'accès {{targets}}, sauf si autre chose le lui accorde.";
        /// `teams.delete_consequence_other`
        TeamsDeleteConsequenceOther => "and its access go together: its {{count}} members immediately lose {{targets}}, unless something else grants that access.", "et ses accès disparaissent ensemble : ses {{count}} membres perdent immédiatement l'accès {{targets}}, sauf si autre chose le leur accorde.";
        /// `teams.delete_consequence_targets_one`
        TeamsDeleteConsequenceTargetsOne => "the {{count}} target it owned", "à {{count}} cible qu'elle possédait";
        /// `teams.delete_consequence_targets_other`
        TeamsDeleteConsequenceTargetsOther => "the {{count}} targets it owned", "aux {{count}} cibles qu'elle possédait";
        /// `teams.delete_header`
        TeamsDeleteHeader => "Delete this team?", "Supprimer cette équipe ?";
        /// `teams.empty`
        TeamsEmpty => "No team yet. Until a target belongs to one, visibility is decided account by account.", "Aucune équipe pour l'instant. Tant qu'une cible n'appartient à aucune, la visibilité se décide compte par compte.";
        /// `teams.error_delete`
        TeamsErrorDelete => "Could not delete the team.", "Impossible de supprimer l'équipe.";
        /// `teams.error_load`
        TeamsErrorLoad => "Could not load the teams.", "Impossible de charger les équipes.";
        /// `teams.error_read_members`
        TeamsErrorReadMembers => "Could not read the current membership.", "Impossible de lire les membres actuels.";
        /// `teams.error_save`
        TeamsErrorSave => "Could not save the team.", "Impossible d'enregistrer l'équipe.";
        /// `teams.error_save_members`
        TeamsErrorSaveMembers => "Could not save the membership.", "Impossible d'enregistrer les membres.";
        /// `teams.global_webhook`
        TeamsGlobalWebhook => "global webhook", "webhook global";
        /// `teams.grants_nothing`
        TeamsGrantsNothing => "grants nothing", "n'accorde rien";
        /// `teams.header_access`
        TeamsHeaderAccess => "Access — {{name}}", "Accès — {{name}}";
        /// `teams.header_create`
        TeamsHeaderCreate => "Create a team", "Créer une équipe";
        /// `teams.header_rename`
        TeamsHeaderRename => "Rename the team", "Renommer l'équipe";
        /// `teams.members_hint`
        TeamsMembersHint => "An administrator is never restricted, so adding one changes nothing for them.", "Un administrateur n'est jamais restreint : l'ajouter ne change rien pour lui.";
        /// `teams.nobody_yet`
        TeamsNobodyYet => "Nobody yet", "Personne pour l'instant";
        /// `teams.own_channel`
        TeamsOwnChannel => "own channel", "canal propre";
        /// `teams.subtitle`
        TeamsSubtitle => "Group monitored targets and delegate visibility by team.", "Regrouper les cibles surveillées et déléguer la visibilité par équipe.";
        /// `teams.targets_hint`
        TeamsTargetsHint => "Every member sees each of these, and only administrators can change the list. A project covers the repositories filed in it at the time of each request, those filed later included.", "Chaque membre voit chacune de ces cibles, et seuls les administrateurs peuvent modifier la liste. Un projet couvre les dépôts qui y sont rangés au moment de chaque requête, y compris ceux rangés plus tard.";
        /// `teams.title`
        TeamsTitle => "Teams & Target Assignment", "Équipes & Attribution des cibles";
        /// `users.access_for`
        UsersAccessFor => "Visibility of", "Visibilité de";
        /// `users.access_help`
        UsersAccessHelp => "This account sees these targets, plus those of its teams — the two sets add up. No target ticked means it sees nothing. A project covers the repositories filed in it at the time of each request, those filed later included.", "Ce compte voit ces cibles, plus celles de ses équipes — les deux ensembles s'additionnent. Aucune cible cochée veut dire qu'il ne voit rien. Un projet couvre les dépôts qui y sont rangés au moment de chaque requête, y compris ceux rangés plus tard.";
        /// `users.access_none`
        UsersAccessNone => "None", "Aucune";
        /// `users.access_read_failed`
        UsersAccessReadFailed => "This account's current targets could not be read.", "Les cibles actuelles de ce compte n'ont pas pu être lues.";
        /// `users.access_role_global`
        UsersAccessRoleGlobal => "This role sees the whole estate without any assignment — the counterpart of its right to read governance. Ticking targets here will change nothing for it.", "Ce rôle voit tout le parc sans affectation — c'est la contrepartie de son droit de lire la gouvernance. Cocher des cibles ici ne changera rien pour lui.";
        UsersAccessRoleConfined => "This role reads the audit log and nothing else: no target is ever shown to it, so ticking targets here will change nothing for it.", "Ce rôle lit le journal d'audit et rien d'autre : aucune cible ne lui est jamais montrée, cocher des cibles ici ne changera donc rien pour lui.";
        /// `users.access_save_failed`
        UsersAccessSaveFailed => "The targets could not be saved.", "Les cibles n'ont pas pu être enregistrées.";
        /// `users.add_user`
        UsersAddUser => "Create User Account", "Créer un utilisateur";
        /// `users.aria_delete`
        UsersAriaDelete => "Delete {{name}}", "Supprimer {{name}}";
        /// `users.aria_disable`
        UsersAriaDisable => "Disable {{name}}", "Désactiver {{name}}";
        /// `users.aria_edit_email`
        UsersAriaEditEmail => "Change the e-mail address of {{name}}", "Modifier l’adresse e-mail de {{name}}";
        /// `users.aria_lift_requirement`
        UsersAriaLiftRequirement => "Lift the password-change requirement of {{name}}", "Lever l'obligation de changer de mot de passe de {{name}}";
        /// `users.aria_reenable`
        UsersAriaReenable => "Re-enable {{name}}", "Réactiver {{name}}";
        /// `users.aria_reset_password`
        UsersAriaResetPassword => "Reset the password of {{name}}", "Réinitialiser le mot de passe de {{name}}";
        /// `users.aria_reset_second_factor`
        UsersAriaResetSecondFactor => "Reset the second factor of {{name}}", "Réinitialiser le second facteur de {{name}}";
        /// `users.col_created`
        UsersColCreated => "Created", "Créé le";
        /// `users.col_sessions`
        UsersColSessions => "Sessions", "Sessions";
        /// `users.col_state`
        UsersColState => "State", "État";
        /// `users.create_header`
        UsersCreateHeader => "Create an account", "Créer un compte";
        /// `users.delete_consequence`
        UsersDeleteConsequence => "and its sessions will be deleted. This is permanent.", "et ses sessions seront supprimées. C'est définitif.";
        /// `users.delete_header`
        UsersDeleteHeader => "Delete this account?", "Supprimer ce compte ?";
        /// `users.display_name`
        UsersDisplayName => "Display name", "Nom affiché";
        /// `users.email`
        UsersEmail => "E-mail address", "Adresse e-mail";
        /// `users.email_change_hint`
        UsersEmailChangeHint => "Where checklist contact reminders are mailed. Leave it empty to clear it.", "L’adresse où sont envoyés les rappels aux contacts des checklists. Laissez le champ vide pour l’effacer.";
        /// `users.email_header`
        UsersEmailHeader => "Change the e-mail address", "Modifier l’adresse e-mail";
        /// `users.email_hint`
        UsersEmailHint => "Where checklist contact reminders are mailed.", "L’adresse où sont envoyés les rappels aux contacts des checklists.";
        /// `users.email_managed_by_directory`
        UsersEmailManagedByDirectory => "The SCIM directory writes this account and would replace its address at its next synchronisation: change it in the directory.", "L’annuaire SCIM écrit ce compte et remplacerait son adresse à sa prochaine synchronisation : modifiez-la dans l’annuaire.";
        /// `users.empty`
        UsersEmpty => "No account.", "Aucun compte.";
        /// `users.error_create`
        UsersErrorCreate => "Could not create this account.", "Impossible de créer ce compte.";
        /// `users.error_delete`
        UsersErrorDelete => "The deletion failed.", "La suppression a échoué.";
        /// `users.error_email`
        UsersErrorEmail => "The e-mail address could not be saved.", "L’adresse e-mail n’a pas pu être enregistrée.";
        /// `users.error_lift`
        UsersErrorLift => "The requirement could not be lifted.", "L'obligation n'a pas pu être levée.";
        /// `users.error_load`
        UsersErrorLoad => "Could not load the account list.", "Impossible de charger la liste des comptes.";
        /// `users.error_operation`
        UsersErrorOperation => "The operation failed.", "L'opération a échoué.";
        /// `users.error_reset`
        UsersErrorReset => "The reset failed.", "La réinitialisation a échoué.";
        /// `users.error_second_factor`
        UsersErrorSecondFactor => "The second factor could not be reset.", "Le second facteur n'a pas pu être réinitialisé.";
        /// `users.initial_password`
        UsersInitialPassword => "Initial password", "Mot de passe initial";
        /// `users.initial_password_hint`
        UsersInitialPasswordHint => "At least 12 characters; not one of the most common passwords, nor the username or the product's name with only digits or symbols added. Shown because you have to pass it on: it stands in for a one-time pass, and the account will have to change it at first sign-in.", "Au moins 12 caractères ; pas l'un des mots de passe les plus courants, ni le nom d'utilisateur ou le nom du produit avec seulement des chiffres ou des symboles ajoutés. Affiché parce que vous devez le transmettre : il tient lieu de code à usage unique, et le compte devra le changer à sa première connexion.";
        /// `users.lift`
        UsersLift => "Lift", "Lever";
        /// `users.lift_consequence`
        UsersLiftConsequence => "{{name}} signs in through the identity provider: the password it was given stops working, and its open sessions close — it signs in again through the provider. The audit log records who lifted it.", "{{name}} se connecte par le fournisseur d'identité : le mot de passe qu'il a reçu cesse de fonctionner et ses sessions ouvertes se ferment — il se reconnecte par le fournisseur. Le journal d'audit enregistre qui l'a levée.";
        /// `users.lift_header`
        UsersLiftHeader => "Lift the password-change requirement?", "Lever l'obligation de changer de mot de passe ?";
        /// `users.must_change_its_password`
        UsersMustChangeItsPassword => "Must change its password", "Doit changer son mot de passe";
        /// `users.reset`
        UsersReset => "Reset", "Réinitialiser";
        /// `users.reset_header`
        UsersResetHeader => "Reset the password", "Réinitialiser le mot de passe";
        /// `users.reset_hint`
        UsersResetHint => "The account will have to change it at its next sign-in.", "Le compte devra le changer à sa prochaine connexion.";
        /// `users.reset_new_password_for`
        UsersResetNewPasswordFor => "New password for", "Nouveau mot de passe pour";
        /// `users.role`
        UsersRole => "Role", "Rôle";
        /// `users.second_factor_consequence`
        UsersSecondFactorConsequence => "{{name}} signs in with its password alone until it enrols a new second factor, and its open sessions close. Its API keys stay: if the account may be compromised, reset its password too. The audit log records who reset it.", "{{name}} se connecte avec son seul mot de passe jusqu'à ce qu'il enrôle un nouveau second facteur, et ses sessions ouvertes se ferment. Ses clés d'API restent : si le compte a pu être compromis, réinitialisez aussi son mot de passe. Le journal d'audit consigne qui l'a réinitialisé.";
        /// `users.second_factor_header`
        UsersSecondFactorHeader => "Reset the second factor?", "Réinitialiser le second facteur ?";
        /// `users.second_factor_reset`
        UsersSecondFactorReset => "Reset", "Réinitialiser";
        /// `users.subtitle`
        UsersSubtitle => "Manage user accounts, RBAC roles and permissions.", "Gestion des comptes d'accès, rôles RBAC et autorisations.";
        /// `users.target_image`
        UsersTargetImage => "Image", "Image";
        /// `users.target_project`
        UsersTargetProject => "Project", "Projet";
        /// `users.target_repository`
        UsersTargetRepository => "Repository", "Dépôt";
        /// `users.title`
        UsersTitle => "User Management", "Gestion des utilisateurs";
        /// `users.username`
        UsersUsername => "Username", "Nom d'utilisateur";
        /// `users.you`
        UsersYou => "you", "vous";
        /// `menu.containers`
        MenuContainers => "Containers", "Conteneurs";
        /// `repositories.add_btn`
        RepositoriesAddBtn => "Add Repository", "Ajouter un dépôt";
        /// `repositories.header_add`
        RepositoriesHeaderAdd => "Add a repository", "Ajouter un dépôt";
        /// `repositories.header_edit`
        RepositoriesHeaderEdit => "Edit this repository", "Modifier ce dépôt";
        /// `repositories.url_hint`
        RepositoriesUrlHint => "https://…, ssh://… or git@host:path", "https://…, ssh://… ou git@hôte:chemin";
        /// `repositories.url_carries_secret`
        RepositoriesUrlCarriesSecret => "This URL carries a password or token. A new repository with credentials in its URL is refused: create an HTTPS token for this host and use the URL without them.", "Cette URL contient un mot de passe ou un jeton. Un nouveau dépôt dont l’URL porte des identifiants est refusé : créez un jeton HTTPS pour cet hôte et utilisez l’URL sans eux.";
        /// `repositories.name_label`
        RepositoriesNameLabel => "Display name", "Nom affiché";
        /// `repositories.subpath_label`
        RepositoriesSubpathLabel => "Sub-path", "Sous-chemin";
        /// `repositories.subpath_hint_before`
        RepositoriesSubpathHintBefore => "The directory to analyse, when only part of the repository is a project. Leave empty for the whole thing.", "Le répertoire à analyser, quand seule une partie du dépôt est un projet. Laissez vide pour l'ensemble.";
        /// `repositories.agent_label`
        RepositoriesAgentLabel => "Required agent", "Agent requis";
        /// `repositories.agent_hint`
        RepositoriesAgentHint => "The label an agent must carry to scan this target — and therefore to receive its deployment key. Left empty, any agent may take it.", "L'étiquette qu'un agent doit porter pour analyser cette cible — et donc pour recevoir sa clé de déploiement. Laissée vide, n'importe quel agent peut la prendre.";
        /// `repositories.target_tier`
        RepositoriesTargetTier => "Business Criticality Tier", "Palier de criticité métier";
        /// `repositories.tier_option_1`
        RepositoriesTierOption1 => "🔴 Tier 1 — Mission Critical (SLA: Critical 3d | High 14d)", "🔴 Palier 1 — Vital (SLA : critique 3 j | élevée 14 j)";
        /// `repositories.tier_option_2`
        RepositoriesTierOption2 => "🟡 Tier 2 — Business Operational (SLA: Critical 14d | High 30d)", "🟡 Palier 2 — Opérationnel (SLA : critique 14 j | élevée 30 j)";
        /// `repositories.tier_option_3`
        RepositoriesTierOption3 => "🟢 Tier 3 — Internal / Lab (SLA: Critical 30d | High 60d)", "🟢 Palier 3 — Interne / labo (SLA : critique 30 j | élevée 60 j)";
        /// `repositories.tier_1_badge`
        RepositoriesTier1Badge => "Tier 1 · Mission Critical", "Palier 1 · Vital";
        /// `repositories.tier_2_badge`
        RepositoriesTier2Badge => "Tier 2 · Operational", "Palier 2 · Opérationnel";
        /// `repositories.tier_3_badge`
        RepositoriesTier3Badge => "Tier 3 · Internal", "Palier 3 · Interne";
        /// `repositories.credential_label`
        RepositoriesCredentialLabel => "Clone credential", "Identifiant de clonage";
        /// `repositories.credential_none`
        RepositoriesCredentialNone => "None — public repository, or this machine’s own configuration", "Aucun — dépôt public, ou configuration propre à cette machine";
        /// `repositories.credential_ssh`
        RepositoriesCredentialSsh => "SSH key", "Clé SSH";
        /// `repositories.credential_https`
        RepositoriesCredentialHttps => "HTTPS token", "Jeton HTTPS";
        /// `repositories.ssh_key_label`
        RepositoriesSshKeyLabel => "Deployment key", "Clé de déploiement";
        /// `repositories.https_token_label`
        RepositoriesHttpsTokenLabel => "HTTPS token", "Jeton HTTPS";
        /// `repositories.https_token_placeholder`
        RepositoriesHttpsTokenPlaceholder => "Choose a token", "Choisir un jeton";
        /// `repositories.https_token_hint`
        RepositoriesHttpsTokenHint => "Only the tokens bound to this URL’s host are offered: a token is never sent to another host.", "Seuls les jetons liés à l’hôte de cette URL sont proposés : un jeton n’est jamais envoyé à un autre hôte.";
        /// `repositories.delete_confirm`
        RepositoriesDeleteConfirm => "Delete this repository?", "Supprimer ce dépôt ?";
        /// `repositories.error_add`
        RepositoriesErrorAdd => "Could not add this repository.", "Impossible d'ajouter ce dépôt.";
        /// `repositories.error_save`
        RepositoriesErrorSave => "Could not save this repository.", "Impossible d'enregistrer ce dépôt.";
        /// `repositories.error_delete`
        RepositoriesErrorDelete => "The deletion failed.", "La suppression a échoué.";
        /// `repositories.error_scan`
        RepositoriesErrorScan => "Could not queue this scan.", "Impossible de mettre cette analyse en file.";
        /// `repositories.scan_queued`
        RepositoriesScanQueued => "Scan queued for {{name}}. It will start as soon as a worker is available.", "Analyse mise en file pour {{name}}. Elle démarrera dès qu'un worker sera disponible.";
        /// `repositories.aria_edit`
        RepositoriesAriaEdit => "Edit {{name}}", "Modifier {{name}}";
        /// `repositories.aria_delete`
        RepositoriesAriaDelete => "Delete {{name}}", "Supprimer {{name}}";
        /// `repositories.aria_scan`
        RepositoriesAriaScan => "Run a scan of {{name}}", "Lancer un scan de {{name}}";
        /// `repositories.outstanding`
        RepositoriesOutstanding => "{{count}} outstanding", "{{count}} en cours";
        /// `repositories.nothing_outstanding`
        RepositoriesNothingOutstanding => "nothing outstanding", "rien en cours";
        /// `repositories.project`
        RepositoriesProject => "Project:", "Projet :";
        /// `containers.title`
        ContainersTitle => "Container Images", "Images Conteneurs";
        /// `containers.add_btn`
        ContainersAddBtn => "Add Container Image", "Ajouter un conteneur";
        /// `containers.header_add`
        ContainersHeaderAdd => "Add an image", "Ajouter une image";
        /// `containers.header_edit`
        ContainersHeaderEdit => "Edit this image", "Modifier cette image";
        /// `containers.empty`
        ContainersEmpty => "No monitored image.", "Aucune image surveillée.";
        /// `containers.load_failed`
        ContainersLoadFailed => "Could not load the container list.", "Impossible de charger la liste des conteneurs.";
        /// `containers.save_failed`
        ContainersSaveFailed => "Could not save this image.", "Impossible d’enregistrer cette image.";
        /// `containers.add_failed`
        ContainersAddFailed => "Could not add this image.", "Impossible d’ajouter cette image.";
        /// `containers.delete_failed`
        ContainersDeleteFailed => "The deletion failed.", "La suppression a échoué.";
        /// `containers.registry`
        ContainersRegistry => "Registry", "Registre";
        /// `containers.registry_hint`
        ContainersRegistryHint => "Empty for the default registry.", "Vide pour le registre par défaut.";
        /// `containers.image_name_label`
        ContainersImageNameLabel => "Image name", "Nom de l'image";
        /// `containers.tag`
        ContainersTag => "Tag", "Tag";
        /// `containers.tag_hint`
        ContainersTagHint => "A tag, or a \"sha256:…\" digest to pin the version that gets scanned.", "Un tag, ou un condensé « sha256:… » pour figer la version analysée.";
        /// `containers.delete_header`
        ContainersDeleteHeader => "Delete this image?", "Supprimer cette image ?";
        /// `containers.scan_queued`
        ContainersScanQueued => "Scan queued for {{reference}}. It will start as soon as a worker is available.", "Analyse mise en file pour {{reference}}. Elle démarrera dès qu’un worker sera disponible.";
        /// `containers.aria_edit`
        ContainersAriaEdit => "Edit {{name}}", "Modifier {{name}}";
        /// `containers.aria_delete`
        ContainersAriaDelete => "Delete {{name}}", "Supprimer {{name}}";
        /// `containers.aria_scan`
        ContainersAriaScan => "Run a scan of {{name}}", "Lancer un scan de {{name}}";
        /// `containers.scan_queue_failed`
        ContainersScanQueueFailed => "Could not queue this scan.", "Impossible de mettre cette analyse en file.";
        /// `schedule.interval_label`
        ScheduleIntervalLabel => "Interval between scans (minutes)", "Intervalle entre deux scans (minutes)";
        /// `schedule.interval_hint`
        ScheduleIntervalHint => "Counted from the last scheduled round, so it drifts: use a cron expression when the hour matters. Zero or empty: the installation's default.", "Compté à partir du dernier passage programmé, il dérive : préférez une expression cron si l'heure compte. Zéro ou vide : le défaut de l'installation.";
        /// `schedule.cron_label`
        ScheduleCronLabel => "Cron expression", "Expression cron";
        /// `schedule.cron_hint`
        ScheduleCronHint => "Five fields — minute, hour, day of month, month, day of week. 0 2 * * * is every day at 02:00, 0 */6 * * * every six hours. The server refuses an expression it cannot read, so a mistake here is reported rather than saved.", "Cinq champs — minute, heure, jour du mois, mois, jour de la semaine. 0 2 * * * correspond à chaque jour à 02h00, 0 */6 * * * toutes les 6 heures. Les erreurs sont signalées immédiatement.";
        /// `schedule.manual_only_label`
        ScheduleManualOnlyLabel => "Manual only — never rescan automatically", "Manuel uniquement — jamais de réanalyse automatique";
        /// `schedule.label_manual`
        ScheduleLabelManual => "manual only", "manuel uniquement";
        /// `schedule.label_cron`
        ScheduleLabelCron => "cron {{cron}}", "cron {{cron}}";
        /// `schedule.every_minutes`
        ScheduleEveryMinutes => "every {{n}} min", "toutes les {{n}} min";
        /// Rust's own: an interval said in the largest unit that divides it — "every 10080 min" is a week.
        ScheduleEveryHour => "every hour", "chaque heure";
        ScheduleEveryHours => "every {{n}} hours", "toutes les {{n}} heures";
        ScheduleEveryDay => "every day", "chaque jour";
        ScheduleEveryDays => "every {{n}} days", "tous les {{n}} jours";
        ScheduleEveryWeek => "every week", "chaque semaine";
        ScheduleEveryWeeks => "every {{n}} weeks", "toutes les {{n}} semaines";
        /// `schedule.label_default`
        ScheduleLabelDefault => "{{every}} (default)", "{{every}} (par défaut)";
        /// `schedule.label_no_default`
        ScheduleLabelNoDefault => "not rescanned (no default)", "pas de réanalyse (aucun défaut)";
        /// `schedule.cron_wins_warning`
        ScheduleCronWinsWarning => "Both are set: the cron schedule wins and the interval is ignored.", "Les deux sont renseignés : la planification cron l'emporte, l'intervalle est ignoré.";
        /// `repositories.https_token_none_for_host`
        RepositoriesHttpsTokenNoneForHost => "No HTTPS token is bound to {{host}}. Declare one for this host first.", "Aucun jeton HTTPS n’est lié à {{host}}. Déclarez-en d’abord un pour cet hôte.";
        /// `repositories.no_key_host_ssh`
        RepositoriesSshKeyNone => "No key — use this machine’s own SSH configuration", "Aucune clé — utiliser la configuration SSH de cette machine";
        /// `repositories.delete_body_one`
        TargetsDeleteBodyOne => "{{name}} and its whole history — scans, findings and {{count}} outstanding issue — will be deleted, with the grants and the API keys restricted to it. This is permanent.", "{{name}} et tout son historique — analyses, constats et {{count}} constat en cours — seront supprimés, avec les accès et les clés d’API qui lui sont restreints. C'est définitif.";
        /// `repositories.delete_body_other`
        TargetsDeleteBodyOther => "{{name}} and its whole history — scans, findings and {{count}} outstanding issues — will be deleted, with the grants and the API keys restricted to it. This is permanent.", "{{name}} et tout son historique — analyses, constats et {{count}} constats en cours — seront supprimés, avec les accès et les clés d’API qui lui sont restreints. C'est définitif.";
        /// `menu.credentials` (this interface's)
        MenuCredentials => "Clone credentials", "Identifiants de clonage";
        /// `ssh_keys.title`
        SshKeysTitle => "SSH keys", "Clés SSH";
        /// `ssh_keys.subtitle`
        SshKeysSubtitle => "The deployment keys used to clone private repositories.", "Clés de déploiement chiffrées utilisées pour cloner les dépôts Git privés.";
        /// `ssh_keys.add_key_btn`
        SshKeysAddKeyBtn => "Add a key", "Ajouter une clé";
        /// `ssh_keys.modal_title`
        SshKeysModalTitle => "Add an SSH key", "Ajouter une clé SSH";
        /// `ssh_keys.name_placeholder`
        SshKeysNamePlaceholder => "deploy-github", "deploy-github";
        /// `ssh_keys.private_key_label`
        SshKeysPrivateKeyLabel => "Private key (OpenSSH format)", "Clé privée (Format OpenSSH)";
        /// `ssh_keys.private_key_hint`
        SshKeysPrivateKeyHint => "Encrypted with AES-256-GCM before writing to the database, under ENCRYPTION_KEY. The clear key is never stored and never returned over this API.", "Chiffrée en AES-256-GCM avant écriture en base avec ENCRYPTION_KEY. La clé en clair n'est jamais stockée ni retournée par l'API.";
        /// `ssh_keys.private_key_placeholder`
        SshKeysPrivateKeyPlaceholder => "-----BEGIN OPENSSH PRIVATE KEY-----", "-----BEGIN OPENSSH PRIVATE KEY-----";
        /// `ssh_keys.public_key_label`
        SshKeysPublicKeyLabel => "Public key", "Clé publique";
        /// `ssh_keys.public_key_hint`
        SshKeysPublicKeyHint => "Optional, but recommended: it allows Vectispire to display the key's fingerprint without having to decrypt its private half.", "Optionnelle mais recommandée : permet à Vectispire d'afficher l'empreinte sans avoir à déchiffrer la partie privée.";
        /// `ssh_keys.generation_notice`
        SshKeysGenerationNotice => "Generating a pair from the interface is not ported yet. Generate one with ssh-keygen -t ed25519, then paste the private half here.", "La génération de biclé depuis l'interface n'est pas encore portée. Générez-en une avec ssh-keygen -t ed25519, puis collez la clé privée ici.";
        /// `ssh_keys.no_keys`
        SshKeysNoKeys => "No key registered.", "Aucune clé enregistrée.";
        /// `ssh_keys.added`
        SshKeysAdded => "Added", "Ajoutée le";
        /// `ssh_keys.encryption`
        SshKeysEncryption => "Encryption", "Chiffrement";
        /// `ssh_keys.repositories`
        SshKeysRepositories => "Repositories", "Dépôts";
        /// `ssh_keys.aria_delete`
        SshKeysAriaDelete => "Delete {{name}}", "Supprimer {{name}}";
        /// this interface's
        SshKeysDeleteQuestion => "Delete the SSH key {{name}}?", "Supprimer la clé SSH {{name}} ?";
        /// `ssh_keys.delete_confirm`, said once nothing uses it
        SshKeysDeleteConsequence => "No repository uses it. Its encrypted private half is deleted and cannot be recovered.", "Aucun dépôt ne l'utilise. Sa partie privée chiffrée est supprimée et ne peut pas être récupérée.";
        /// `ssh_keys.error_load`
        SshKeysErrorLoad => "Could not load the key list.", "Impossible de charger la liste des clés.";
        /// `ssh_keys.error_add`
        SshKeysErrorAdd => "Could not add this key.", "Impossible d'ajouter cette clé.";
        /// `ssh_keys.error_delete`
        SshKeysErrorDelete => "The deletion failed.", "La suppression a échoué.";
        /// `ssh_keys.encryption_status.current`
        SshKeysEncryptionCurrent => "OK", "OK";
        /// `ssh_keys.encryption_status.rotate`
        SshKeysEncryptionRotate => "Rotate", "À faire tourner";
        /// `ssh_keys.encryption_status.unreadable`
        SshKeysEncryptionUnreadable => "Unreadable", "Illisible";
        /// `ssh_keys.encryption_status.current_hint`
        SshKeysCurrentHint => "Encrypted with the current encryption key.", "Chiffrée avec la clé de chiffrement actuelle.";
        /// `ssh_keys.encryption_status.previous_key_hint`
        SshKeysPreviousKeyHint => "Encrypted with a previous encryption key. Add it again to move it under ENCRYPTION_KEY, move the repositories to the new key, and delete this one — and if it dates from the default key published in the repository, its private half is public: generate a new pair.", "Chiffrée avec une clé de chiffrement précédente. Ajoutez-la à nouveau pour la passer sous ENCRYPTION_KEY, déplacez les dépôts vers la nouvelle et supprimez celle-ci — et si elle date de la clé par défaut publiée dans le dépôt, sa moitié privée est publique : générez une nouvelle paire.";
        /// `ssh_keys.encryption_status.unreadable_hint`
        SshKeysUnreadableHint => "No configured key decrypts this value: the next clone that needs it will fail. Add the previous key to VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS, or replace this SSH key.", "Aucune clé configurée ne déchiffre cette valeur : le prochain clone qui en a besoin échouera. Ajoutez la clé précédente à VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS, ou remplacez cette clé SSH.";
        /// this interface's
        CredentialsInUse => "Used by {{count}} repository(ies): detach it from them before deleting it.", "Utilisé par {{count}} dépôt(s) : détachez-le de ces dépôts avant de le supprimer.";
        /// this interface's
        CredentialsAdded => "{{name}} added. Its secret is stored encrypted and will not be shown again.", "{{name}} ajouté. Son secret est stocké chiffré et ne sera plus jamais affiché.";
        /// `git_tokens.title`
        GitTokensTitle => "HTTPS tokens", "Jetons HTTPS";
        /// `git_tokens.subtitle`
        GitTokensSubtitle => "Access tokens repositories clone with over HTTPS. Each is bound to one host and is sent to no other.", "Les jetons d’accès avec lesquels les dépôts sont clonés en HTTPS. Chacun est lié à un hôte et n’est envoyé à aucun autre.";
        /// `git_tokens.add_btn`
        GitTokensAddBtn => "Add a token", "Ajouter un jeton";
        /// `git_tokens.modal_title`
        GitTokensModalTitle => "Add an HTTPS token", "Ajouter un jeton HTTPS";
        /// `git_tokens.name_placeholder`
        GitTokensNamePlaceholder => "gitlab-ci-read", "gitlab-ci-lecture";
        /// `git_tokens.host`
        GitTokensHost => "Host", "Hôte";
        /// `git_tokens.host_hint`
        GitTokensHostHint => "The bare host name, as in the repository URL: gitlab.example.com — no scheme, port or path. The token is only ever sent to this host.", "Le nom d’hôte seul, tel qu’il figure dans l’URL du dépôt : gitlab.example.com — sans schéma, port ni chemin. Le jeton n’est jamais envoyé qu’à cet hôte.";
        /// `git_tokens.username`
        GitTokensUsername => "Username", "Nom d’utilisateur";
        /// `git_tokens.username_hint`
        GitTokensUsernameHint => "Some providers expect a particular username with a token (Bitbucket, some GitLab setups). Left empty, the provider default is used.", "Certains hébergeurs attendent un nom d’utilisateur précis avec un jeton (Bitbucket, certaines installations GitLab). Laissé vide, celui par défaut de l’hébergeur est utilisé.";
        /// `git_tokens.token`
        GitTokensToken => "Token", "Jeton";
        /// `git_tokens.token_hint`
        GitTokensTokenHint => "A read-only token is enough to clone. It is stored encrypted and never shown again.", "Un jeton en lecture seule suffit pour cloner. Il est stocké chiffré et n’est plus jamais affiché.";
        /// `git_tokens.none`
        GitTokensNone => "No HTTPS token yet.", "Aucun jeton HTTPS pour l’instant.";
        /// this interface's
        GitTokensDeleteQuestion => "Delete the HTTPS token {{name}}?", "Supprimer le jeton HTTPS {{name}} ?";
        /// `git_tokens.delete_confirm`, said once nothing uses it
        GitTokensDeleteConsequence => "No repository uses it. The encrypted token is deleted and cannot be recovered; revoke it at its forge too.", "Aucun dépôt ne l’utilise. Le jeton chiffré est supprimé et ne peut pas être récupéré ; révoquez-le aussi chez son hébergeur.";
        /// `git_tokens.error_load`
        GitTokensErrorLoad => "Could not load the HTTPS tokens.", "Impossible de charger les jetons HTTPS.";
        /// `git_tokens.error_add`
        GitTokensErrorAdd => "Could not add the token.", "Impossible d’ajouter le jeton.";
        /// `git_tokens.error_delete`
        GitTokensErrorDelete => "Could not delete the token.", "Impossible de supprimer le jeton.";
        /// `git_tokens.encryption_status.previous_key_hint`
        GitTokensPreviousKeyHint => "Encrypted with a previous encryption key. Add it again to move it under ENCRYPTION_KEY, then delete this one.", "Chiffré avec une clé de chiffrement précédente. Ajoutez-le à nouveau pour le placer sous ENCRYPTION_KEY, puis supprimez celui-ci.";
        /// `git_tokens.encryption_status.unreadable_hint`
        GitTokensUnreadableHint => "No configured key decrypts this token: the next clone that needs it will fail. Add the previous key to VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS, or replace this token.", "Aucune clé configurée ne déchiffre ce jeton : le prochain clonage qui en a besoin échouera. Ajoutez l’ancienne clé à VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS, ou remplacez ce jeton.";
        /// this interface's
        FilingAria => "File {{name}} into a project", "Classer {{name}} dans un projet";
        /// this interface's
        FilingTitle => "Project of {{name}}", "Projet de {{name}}";
        /// this interface's
        FilingCurrent => "Filed in {{project}}.", "Classé dans {{project}}.";
        /// this interface's
        FilingNone => "In no project.", "Dans aucun projet.";
        /// this interface's
        FilingChoose => "Project", "Projet";
        /// this interface's
        FilingFileBtn => "File here", "Classer ici";
        /// this interface's
        FilingRemoveBtn => "Remove from {{project}}", "Retirer de {{project}}";
        /// this interface's
        FilingHint => "Whoever holds a project's grant sees what is filed in it: filing, moving or removing a target changes who sees it, at once.", "Qui détient l’accès à un projet voit ce qui y est classé : classer, déplacer ou retirer une cible change aussitôt qui la voit.";
        /// this interface's
        FilingNoProjects => "No project exists yet.", "Aucun projet n’existe encore.";
        /// this interface's
        FilingError => "The filing failed.", "Le classement a échoué.";
        /// this interface's
        FilingDone => "{{name}} filed into {{project}}.", "{{name}} classé dans {{project}}.";
        /// this interface's
        FilingRemoved => "{{name}} removed from its project.", "{{name}} retiré de son projet.";
        // ---- solutions and projects
        /// `menu.solutions`
        MenuSolutions => "Solutions & projects", "Solutions et projets";
        /// `solutions.title`
        SolutionsTitle => "Solutions & projects", "Solutions et projets";
        /// `solutions.subtitle`
        SolutionsSubtitle => "Which repositories and images make up which product. Figures cover only what you may see.", "Quels dépôts et quelles images composent quel produit. Les chiffres ne couvrent que ce que vous pouvez voir.";
        /// `solutions.new_solution`
        SolutionsNewSolution => "New solution", "Nouvelle solution";
        /// `solutions.new_project`
        SolutionsNewProject => "New project", "Nouveau projet";
        /// `solutions.repository_count`
        SolutionsRepositoryCount => "Repositories: {{count}}", "Dépôts : {{count}}";
        /// `solutions.container_count`
        SolutionsContainerCount => "Images: {{count}}", "Images : {{count}}";
        /// `solutions.partial`
        SolutionsPartial => "Partially visible: {{count}} repositories and {{images}} images you can see", "Visible en partie : {{count}} dépôts et {{images}} images que vous pouvez voir";
        /// `solutions.no_open_issues`
        SolutionsNoOpenIssues => "No open issues", "Aucun constat ouvert";
        /// `solutions.empty`
        SolutionsEmpty => "No solution is visible to you yet.", "Aucune solution ne vous est encore visible.";
        /// `solutions.empty_admin`
        SolutionsEmptyAdmin => "No solution yet. Create one, then add projects to it and file repositories and images into them.", "Aucune solution pour l'instant. Créez-en une, ajoutez-y des projets, puis rangez-y les dépôts et les images.";
        /// `solutions.no_projects`
        SolutionsNoProjects => "No project in this solution yet.", "Aucun projet dans cette solution pour l'instant.";
        /// `solutions.no_repositories`
        SolutionsNoRepositories => "No repository or image filed in this project.", "Aucun dépôt ni aucune image rangés dans ce projet.";
        /// `solutions.unfiled`
        SolutionsUnfiled => "No project", "Sans projet";
        /// `solutions.unfiled_hint`
        SolutionsUnfiledHint => "Repositories and images not filed in any project. Nothing is inferred: an administrator files them.", "Les dépôts et images rangés dans aucun projet. Rien n'est déduit : un administrateur les range.";
        /// `solutions.unfiled_empty`
        SolutionsUnfiledEmpty => "Every repository and image you can see is filed in a project.", "Tous les dépôts et images que vous voyez sont rangés dans un projet.";
        /// `solutions.aria_edit`
        SolutionsAriaEdit => "Rename or describe {{name}}", "Renommer ou décrire {{name}}";
        /// `solutions.aria_delete`
        SolutionsAriaDelete => "Delete {{name}}", "Supprimer {{name}}";
        /// `solutions.aria_unfile`
        SolutionsAriaUnfile => "Remove {{name}} from its project", "Retirer {{name}} de son projet";
        /// `solutions.aria_file`
        SolutionsAriaFile => "File into project: {{name}}", "Ranger dans un projet : {{name}}";
        /// `solutions.file`
        SolutionsFile => "File into project", "Ranger dans un projet";
        /// `solutions.header_new_solution`
        SolutionsHeaderNewSolution => "New solution", "Nouvelle solution";
        /// `solutions.header_edit_solution`
        SolutionsHeaderEditSolution => "Edit solution", "Modifier la solution";
        /// `solutions.header_new_project`
        SolutionsHeaderNewProject => "New project in {{solution}}", "Nouveau projet dans {{solution}}";
        /// `solutions.header_edit_project`
        SolutionsHeaderEditProject => "Edit project", "Modifier le projet";
        /// `solutions.header_delete_solution`
        SolutionsHeaderDeleteSolution => "Delete solution", "Supprimer la solution";
        /// `solutions.header_delete_project`
        SolutionsHeaderDeleteProject => "Delete project", "Supprimer le projet";
        /// `solutions.header_unfile`
        SolutionsHeaderUnfile => "Remove from project", "Retirer du projet";
        /// `solutions.delete_solution_consequence`
        SolutionsDeleteSolutionConsequence => "Delete the solution {{name}}? This is refused while it still holds projects: move them to another solution or delete them first.", "Supprimer la solution {{name}} ? C'est refusé tant qu'elle contient des projets : déplacez-les vers une autre solution ou supprimez-les d'abord.";
        /// `solutions.delete_project_consequence`
        SolutionsDeleteProjectConsequence => "Delete the project {{name}}? Its {{count}} repositories and {{images}} images return to “no project”, and every grant naming this project is revoked: the accounts and teams that saw them through it stop seeing them. No repository, image or finding is deleted.", "Supprimer le projet {{name}} ? Ses {{count}} dépôts et {{images}} images reviennent à « sans projet », et toute attribution qui nomme ce projet est révoquée : les comptes et équipes qui les voyaient par elle cessent de les voir. Aucun dépôt, aucune image ni aucun constat n'est supprimé.";
        /// `solutions.unfile_consequence`
        SolutionsUnfileConsequence => "Return {{target}} to “no project”? Accounts and teams that see it only through a grant on {{project}} stop seeing it.", "Renvoyer {{target}} à « sans projet » ? Les comptes et équipes qui ne le voient que par une attribution sur {{project}} cessent de le voir.";
        /// `solutions.choose_project`
        SolutionsChooseProject => "Choose a project", "Choisir un projet";
        /// `solutions.file_consequence`
        SolutionsFileConsequence => "Filing {{target}} into {{to}} is an access change: every account and team granted {{to}} will see it.", "Ranger {{target}} dans {{to}} change des accès : tout compte et toute équipe titulaires d'une attribution sur {{to}} le verront.";
        /// `solutions.error_load`
        SolutionsErrorLoad => "The solutions could not be loaded.", "Les solutions n'ont pas pu être chargées.";
        /// `solutions.error_save`
        SolutionsErrorSave => "The change could not be saved.", "La modification n'a pas pu être enregistrée.";
        /// `solutions.error_change`
        SolutionsErrorChange => "The change was not applied.", "La modification n'a pas été appliquée.";
        /// `solutions.move_project_btn`
        SolutionsMoveProjectBtn => "Move to…", "Déplacer vers…";
        /// `solutions.aria_move_project`
        SolutionsAriaMoveProject => "Move to another solution: {{name}}", "Déplacer vers une autre solution : {{name}}";
        /// `solutions.header_move_project`
        SolutionsHeaderMoveProject => "Move {{name}}", "Déplacer {{name}}";
        /// `solutions.choose_solution`
        SolutionsChooseSolution => "Choose a solution", "Choisir une solution";
        /// `solutions.move_project_new_name`
        SolutionsMoveProjectNewName => "New name", "Nouveau nom";
        /// `solutions.move_project_consequence`
        SolutionsMoveProjectConsequence => "Everything {{project}} holds goes with it: its repositories, images, grants, checklists, plugins and SARIF sources. Nobody gains or loses sight of anything.", "Tout ce que contient {{project}} le suit : ses dépôts, images, attributions, checklists, plugins et sources SARIF. Personne ne gagne ni ne perd la vue sur quoi que ce soit.";
        /// this interface's
        SolutionsChecklistOpen => "Its security checklist is open to you.", "Sa checklist de sécurité vous est ouverte.";
        /// this interface's
        SolutionsLanguages => "Languages: {{languages}}", "Langages : {{languages}}";
        /// this interface's
        SolutionsLanguagesUnknown => "Languages unknown for {{count}} repositories (never scanned, or no census).", "Langages inconnus pour {{count}} dépôts (jamais analysés, ou sans recensement).";
        /// this interface's
        SolutionsOpenIssues => "Open issues: {{count}}", "Constats ouverts : {{count}}";
        /// `project.title`
        ProjectTitle => "Project", "Projet";
        /// `project.in_solution`
        ProjectInSolution => "In the solution {{solution}}", "Dans la solution {{solution}}";
        /// `project.back`
        ProjectBack => "Back to solutions", "Retour aux solutions";
        /// `project.not_found`
        ProjectNotFound => "This project does not exist, or you see none of its repositories and images.", "Ce projet n’existe pas, ou vous ne voyez aucun de ses dépôts ni de ses images.";
        /// `project.open_issues`
        ProjectOpenIssues => "Open issues: {{count}}", "Constats ouverts : {{count}}";
        /// `project.components_title`
        ProjectComponentsTitle => "Components", "Composants";
        /// `project.incomplete_one`
        ProjectIncompleteOne => "Incomplete list: {{count}} target listed no components — never scanned, or scanned without an SBOM. What it carries is not below.", "Liste incomplète : {{count}} cible n’a listé aucun composant — jamais analysée, ou analysée sans SBOM. Ce qu’elle contient n’est pas ci-dessous.";
        /// `project.incomplete_other`
        ProjectIncompleteOther => "Incomplete list: {{count}} targets listed no components — never scanned, or scanned without an SBOM. What they carry is not below.", "Liste incomplète : {{count}} cibles n’ont listé aucun composant — jamais analysées, ou analysées sans SBOM. Ce qu’elles contiennent n’est pas ci-dessous.";
        /// `project.components_partial`
        ProjectComponentsPartial => "Only the repositories and images you can see are listed.", "Seuls les dépôts et images que vous voyez sont listés.";
        /// `project.targets_title`
        ProjectTargetsTitle => "Inventory by target", "Inventaire par cible";
        /// `project.filter_label`
        ProjectFilterLabel => "Filter by name", "Filtrer par nom";
        /// `project.component_count`
        ProjectComponentCount => "{{shown}} of {{total}}", "{{shown}} sur {{total}}";
        /// `project.col_name`
        ProjectColName => "Component", "Composant";
        /// `project.col_version`
        ProjectColVersion => "Version", "Version";
        /// `project.col_type`
        ProjectColType => "Type", "Type";
        /// `project.col_carriers`
        ProjectColCarriers => "Carried by", "Porté par";
        /// `project.no_components`
        ProjectNoComponents => "No component.", "Aucun composant.";
        /// `project.error_load`
        ProjectErrorLoad => "The project could not be loaded.", "Le projet n’a pas pu être chargé.";
        /// `project.error_components`
        ProjectErrorComponents => "The project’s components could not be loaded.", "Les composants du projet n’ont pas pu être chargés.";
        /// `project.inventory_listed_one`
        ProjectInventoryListedOne => "{{count}} component", "{{count}} composant";
        /// `project.inventory_listed_other`
        ProjectInventoryListedOther => "{{count}} components", "{{count}} composants";
        /// `project.inventory_empty`
        ProjectInventoryEmpty => "No component in its SBOM", "Aucun composant dans son SBOM";
        /// `project.inventory_absent`
        ProjectInventoryAbsent => "No SBOM", "Pas de SBOM";
        /// `project.inventory_never_scanned`
        ProjectInventoryNeverScanned => "Never scanned", "Jamais analysée";
        /// this interface's
        ProjectScannedAt => "scanned {{at}}", "analysée le {{at}}";
        /// this interface's
        ProjectSolutionUnreadable => "its solution could not be read", "sa solution n'a pas pu être lue";
    }
}

/// `{{name}}` replaced by its value, in one pass: a value is never read again for placeholders, so a name
/// someone typed — `{{count}}` for a repository — is shown as typed. Before, each value was substituted in
/// turn over the whole text, and a value holding a later name was filled in as well.
///
/// **A placeholder without its value is the caller's defect**: a debug build stops on it — every rendering
/// test is one, and `tests/placeholders.rs` checks the calls it can read —, a release shows "…" in its place
/// rather than the raw `{{name}}`.
#[must_use]
pub fn fill(template: &str, values: &[(&str, &str)]) -> String {
    substitute(template, values).unwrap_or_else(|missing| {
        debug_assert!(
            missing.is_empty(),
            "`fill` has no value for {{{{{missing}}}}} in {template:?}"
        );
        let shown: Vec<(&str, &str)> = placeholders(template)
            .into_iter()
            .map(|name| {
                let value = values
                    .iter()
                    .find(|(known, _)| *known == name)
                    .map_or("…", |(_, value)| *value);
                (name, value)
            })
            .collect();
        substitute(template, &shown).unwrap_or_default()
    })
}

/// The text with every `{{name}}` replaced, or the first name `values` lacks.
fn substitute<'t>(template: &'t str, values: &[(&str, &str)]) -> Result<String, &'t str> {
    let mut text = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        text.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            break;
        };
        let name = &after[..end];
        let value = values
            .iter()
            .find(|(known, _)| *known == name)
            .ok_or(name)?;
        text.push_str(value.1);
        rest = &after[end + 2..];
    }
    text.push_str(rest);
    Ok(text)
}

/// The names a template quotes, in order, each once.
#[must_use]
pub fn placeholders(template: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            break;
        };
        if !names.contains(&&after[..end]) {
            names.push(&after[..end]);
        }
        rest = &after[end + 2..];
    }
    names
}

/// Declares the problem codes this interface knows, each with its French sentence when it has one.
macro_rules! problems {
    ($( $(#[$meta:meta])* $variant:ident => $wire:literal $(, $fr:literal)?; )+) => {
        /// A problem's `code` the interface knows. The server sends it as a string (decision 0043 §6), modules
        /// adding their own (`issue-changed-meanwhile`…) beside the domain's `ProblemCode`: it is read **once**,
        /// here, into this enum — a screen compares variants, never spellings.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum KnownProblem {
            $( $(#[$meta])* $variant ),+
        }

        impl KnownProblem {
            /// Every code, in declaration order.
            pub const ALL: &'static [Self] = &[$( Self::$variant ),+];

            /// The code spelled exactly so, or `None` for one this interface does not know.
            #[must_use]
            pub fn from_wire(code: &str) -> Option<Self> {
                match code {
                    $( $wire => Some(Self::$variant), )+
                    _ => None,
                }
            }

            #[must_use]
            pub const fn wire_name(self) -> &'static str {
                match self { $( Self::$variant => $wire ),+ }
            }

            /// The French sentence; English is the server's `detail`, which says the same.
            #[must_use]
            pub const fn french(self) -> Option<&'static str> {
                match self { $( Self::$variant => problems!(@french $($fr)?) ),+ }
            }
        }
    };
    (@french $fr:literal) => { Some($fr) };
    (@french) => { None };
}

problems! {
    IntegrationDisabled => "integration-disabled", "L'intégration {{integration}} est désactivée sur cette installation. Un gouverneur de la plateforme la réactive dans Administration → Intégrations ; la même requête réussit alors.";
    ForgeDiscoveryInProgress => "forge-discovery-in-progress", "Une découverte de cette connexion est déjà en attente ou en cours : c'est celle-là qu'il faut suivre.";
    ForgeDiscoveryNotSelectable => "forge-discovery-not-selectable", "Les dépôts se choisissent dans une découverte terminée, ou partielle — pas dans celle-ci.";
    ForgeDiscoverySuperseded => "forge-discovery-superseded", "Une découverte plus récente de cette connexion s'est terminée depuis : choisissez dans celle-là.";
    IntegrationInUse => "integration-in-use", "L'intégration {{integration}} est encore utilisée et n'a pas été désactivée : modifiez d'abord ce qui l'utilise — le serveur précise : {{detail}}";
    InvalidRequest => "invalid-request", "Requête refusée — le serveur précise : {{detail}}";
    AuthenticationRequired => "authentication-required", "Identification requise : aucun identifiant, ou un identifiant qui n'est pas valide. Reconnectez-vous, ou vérifiez la clé.";
    Forbidden => "forbidden", "Votre compte n'a pas le droit de faire ceci.";
    CredentialNotAccepted => "credential-not-accepted", "Cette route n'accepte pas une clé d'API ni un identifiant d'agent.";
    PasswordChangeRequired => "password-change-required", "Changez d'abord votre mot de passe.";
    ReauthenticationRequired => "reauthentication-required", "Cette session a commencé il y a plus de cinq minutes : reconnectez-vous, puis terminez l'autre session.";
    SecondFactorRequired => "second-factor-required", "Un administrateur se connecte avec un second facteur : activez-le, puis reconnectez-vous avec son code. Un administrateur ne retire pas le sien.";
    PasswordRequired => "password-required", "Un mot de passe est requis.";
    PasswordTooShort => "password-too-short", "Le mot de passe doit compter au moins 12 caractères.";
    PasswordUnchanged => "password-unchanged", "Le nouveau mot de passe est identique à l'ancien.";
    PasswordTooCommon => "password-too-common", "Ce mot de passe fait partie des mots de passe les plus courants, les premiers qu'un attaquant essaie : choisissez-en un autre.";
    PasswordBuiltOnUsername => "password-built-on-username", "Ce mot de passe est le nom d'utilisateur du compte avec seulement des chiffres ou des symboles ajoutés : choisissez-en un autre.";
    PasswordBuiltOnBrand => "password-built-on-brand", "Ce mot de passe est le nom de cette installation avec seulement des chiffres ou des symboles ajoutés : choisissez-en un autre.";
    PasswordBreached => "password-breached", "Ce mot de passe figure dans une fuite de données connue, et les attaquants l'essaient déjà : choisissez-en un autre.";
    PasswordBuiltOnProduct => "password-built-on-product", "Ce mot de passe est le nom du produit, Vectispire, avec seulement des chiffres ou des symboles ajoutés : choisissez-en un autre.";
    ImportRefused => "import-refused", "Import refusé — le serveur précise : {{detail}}";
    NotFound => "not-found", "Introuvable — ou hors de ce que vous pouvez voir.";
    NoSuchRoute => "no-such-route", "Rien n'est servi à cette adresse.";
    MethodNotAllowed => "method-not-allowed", "Cette route n'accepte pas cette méthode.";
    NotAcceptable => "not-acceptable", "Cette route ne peut pas répondre dans le format demandé.";
    UnsupportedMediaType => "unsupported-media-type", "Cette route ne lit pas un corps dans ce format.";
    Conflict => "conflict", "L'état actuel refuse cette action — le serveur précise : {{detail}}";
    TargetAlreadyRegistered => "target-already-registered", "Ce dépôt est déjà une cible, sur la même branche et le même sous-chemin — le serveur précise : {{detail}}";
    AlreadyQueued => "already-queued", "Une analyse de cette cible est déjà en file d'attente.";
    NotAttestable => "not-attestable", "Cette analyse n'a rien à attester — le serveur précise : {{detail}}";
    SolutionNotEmpty => "solution-not-empty", "Cette solution contient encore des projets.";
    PluginConflict => "plugin-conflict", "L'état du plugin refuse cette action — le serveur précise : {{detail}}";
    PreconditionFailed => "precondition-failed", "Une condition préalable n'est pas remplie — le serveur précise : {{detail}}";
    EncryptionKeyMissing => "encryption-key-missing", "La clé de chiffrement n'est pas configurée sur ce déploiement : un opérateur doit la définir.";
    CredentialWithheld => "credential-withheld", "Un identifiant ne peut pas être transmis à l'agent — le serveur précise : {{detail}}";
    ContentTooLarge => "content-too-large", "Contenu trop volumineux pour cette route — le serveur précise : {{detail}}";
    UnsafeUrl => "unsafe-url", "Destination refusée par la politique des appels sortants — le serveur précise : {{detail}}";
    Unprocessable => "unprocessable", "Requête impossible à traiter — le serveur précise : {{detail}}";
    RateLimited => "rate-limited", "Trop de tentatives. Réessayez dans {{retryAfterSeconds}} secondes.";
    AccountThrottled => "account-throttled", "Ce compte reçoit trop de connexions échouées depuis d'autres endroits. Connectez-vous depuis un appareil habituel, avec votre code d'authentification, ou réessayez dans {{retryAfterSeconds}} secondes.";
    UnexpectedFailure => "unexpected-failure", "Échec inattendu. Référence à transmettre à votre administrateur : {{correlationId}}";
    Unavailable => "unavailable", "Service momentanément indisponible : réessayez dans quelques minutes.";
    UploadInfected => "upload-infected", "Fichier refusé : l'antivirus y a détecté un logiciel malveillant, et rien n'a été enregistré. Le serveur précise : {{detail}}";
    AntivirusUnavailable => "antivirus-unavailable", "L'antivirus n'a pas pu analyser ce fichier, qui n'a donc pas été accepté : rien n'a été enregistré. Réessayez plus tard, ou signalez-le à un opérateur.";
    OwnAccountRequest => "own-account-request", "Vous avez déposé cette demande : la double validation exige qu'un autre administrateur l'approuve.";
    PasswordKnownToAdministrator => "password-known-to-administrator", "Ce compte ne peut pas recevoir un rôle qui approuve par cette demande : un administrateur qui la dépose ou l'approuve a créé ce compte ou réinitialisé son mot de passe récemment, et peut le connaître. Le serveur précise : {{detail}}";
    IssueChangedMeanwhile => "issue-changed-meanwhile", "Le constat a changé pendant l'enregistrement de cette décision — une analyse ou une autre personne l'a modifié avant. Rien n'a été enregistré : rechargez le constat et reprenez la décision.";
    TriageApprovalDiffers => "triage-approval-differs", "Cette demande ne peut être accordée que telle qu'elle a été demandée. Accordez-la, ou refusez-la (en cours d'examen ou affecté) puis enregistrez votre propre décision. Le serveur précise : {{detail}}";
    RuleSetActivationLosesIssues => "rule-set-activation-loses-issues", "Ce changement résoudrait des constats ouverts à la prochaine analyse, avec leur triage, et le nombre accepté n'est pas le leur — relisez l'impact et recommencez. Le serveur précise : {{detail}}";
    ReportPluginIdTaken => "report-plugin-id-taken", "Cet identifiant de plugin de rapport est déjà pris : un identifiant n'est jamais réutilisé.";
    ReportPluginNotPending => "report-plugin-not-pending", "Ce manifeste n'attend pas d'approbation.";
    ReportPluginFourEyes => "report-plugin-four-eyes", "Double validation : vous avez enregistré ce manifeste, quelqu'un d'autre doit l'approuver.";
    ReportPluginWithdrawn => "report-plugin-withdrawn", "Ce manifeste a été retiré : il ne s'exécute plus jamais, et une image corrigée est un nouveau manifeste.";
    ReportPluginNotApproved => "report-plugin-not-approved", "Ce plugin de rapport n'a pas de manifeste approuvé : il ne peut pas être activé.";
    ApproverNotIndependent => "approver-not-independent", "Vous ne pouvez pas approuver cette demande : son auteur a administré votre compte récemment (création, réinitialisation du mot de passe ou changement de rôle). Une autre personne doit l'approuver. Le serveur précise : {{detail}}";
    /// Read by the SBOM comparison, which words it itself.
    SbomUnreadable => "sbom-unreadable";
}

/// A problem in the reader's language: the French sentence of its code, quoting the facts the problem
/// states (`detail`, `retryAfterSeconds`, `correlationId`, `integration`); otherwise the server's English
/// `detail`. A sentence whose fact the answer did not carry falls back to the detail too — the French
/// interface once said "réessayez dans {{retryAfterSeconds}} secondes", the facts never having been read.
#[must_use]
pub fn problem(
    lang: Lang,
    known: Option<KnownProblem>,
    detail: &str,
    facts: &[(&str, &str)],
) -> String {
    let template = match lang {
        Lang::Fr => known.and_then(KnownProblem::french),
        Lang::En => None,
    };
    let mut values = vec![("detail", detail)];
    values.extend_from_slice(facts);
    template
        .and_then(|t| substitute(t, &values).ok())
        .unwrap_or_else(|| detail.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn problems_read_in_french_by_code_and_in_english_by_detail() {
        assert_eq!(
            problem(
                Lang::En,
                KnownProblem::from_wire("password-change-required"),
                "A password change is required.",
                &[]
            ),
            "A password change is required."
        );
        assert_eq!(
            problem(
                Lang::Fr,
                KnownProblem::from_wire("password-change-required"),
                "x",
                &[]
            ),
            "Changez d'abord votre mot de passe."
        );
        assert_eq!(
            problem(
                Lang::Fr,
                KnownProblem::from_wire("a-code-of-tomorrow"),
                "detail",
                &[]
            ),
            "detail"
        );
        // A refused password is named in French by its code, never by echoing the English detail.
        for code in [
            "password-required",
            "password-too-short",
            "password-unchanged",
            "password-too-common",
            "password-built-on-username",
            "password-built-on-brand",
            "password-built-on-product",
            "password-breached",
        ] {
            let french = problem(
                Lang::Fr,
                KnownProblem::from_wire(code),
                "English detail",
                &[],
            );
            assert!(french.contains("mot de passe"), "{code}: {french}");
            assert!(!french.contains("English detail"), "{code}");
        }
        // Four-eyes refuses an approver who filed the request in its own words, never as a bare conflict.
        let own = problem(
            Lang::Fr,
            KnownProblem::from_wire("own-account-request"),
            "You filed this request…",
            &[],
        );
        assert!(own.contains("double validation"));
        assert_eq!(
            problem(
                Lang::En,
                KnownProblem::from_wire("own-account-request"),
                "You filed this request…",
                &[]
            ),
            "You filed this request…"
        );
        assert_eq!(
            fill("{{a}} and {{b}}", &[("a", "1"), ("b", "2")]),
            "1 and 2"
        );
    }

    #[test]
    fn a_value_is_never_read_again_for_placeholders() {
        assert_eq!(
            fill(
                "{{name}}: {{count}}",
                &[("name", "{{count}}"), ("count", "3")]
            ),
            "{{count}}: 3"
        );
        assert_eq!(fill("no placeholder", &[("unused", "x")]), "no placeholder");
        assert_eq!(placeholders("{{a}} {{b}} {{a}}"), vec!["a", "b"]);
    }

    #[test]
    #[should_panic(expected = "no value for {{count}}")]
    fn a_placeholder_without_its_value_stops_a_debug_build() {
        let _ = fill("{{count}} issues", &[("name", "x")]);
    }

    #[test]
    fn a_problem_quotes_its_facts_or_falls_back_to_its_detail() {
        let throttled = KnownProblem::from_wire("rate-limited");
        assert_eq!(
            problem(
                Lang::Fr,
                throttled,
                "Too many.",
                &[("retryAfterSeconds", "30")]
            ),
            "Trop de tentatives. Réessayez dans 30 secondes."
        );
        // The fact missing: the English detail, never the marker.
        assert_eq!(problem(Lang::Fr, throttled, "Too many.", &[]), "Too many.");
        for known in KnownProblem::ALL {
            assert_eq!(KnownProblem::from_wire(known.wire_name()), Some(*known));
            let quoted = known.french().map(placeholders).unwrap_or_default();
            for name in quoted {
                assert!(
                    [
                        "detail",
                        "retryAfterSeconds",
                        "correlationId",
                        "integration"
                    ]
                    .contains(&name),
                    "{known:?} quotes {name}, which no problem carries"
                );
            }
        }
    }
}
