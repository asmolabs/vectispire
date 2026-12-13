//! The documents an auditor takes away and the two evidence screens: a scan's documents, the history's PDF and
//! OpenVEX, a target's posture and VEX, an image's SBOM, the compliance screen's exports and signature check, the
//! certified scope and the gate's verdict register. The Angular interface's wording where it had the screen.

words! {
    /// A word of the downloads and of the evidence screens.
    pub enum Words {
        // A download, wherever it is offered.
        DownloadFailed => "The download failed:", "Le téléchargement a échoué :";

        // A scan's page.
        ScanDocsTitle => "Documents", "Documents";
        ScanDocsHint => "What an assessor asks of a scan: its components, what produced the result, and what the publisher says of each vulnerability.",
            "Ce qu’un évaluateur demande d’un scan : ses composants, ce qui a produit le résultat, et ce que l’éditeur dit de chaque vulnérabilité.";
        ScanSbom => "Download SBOM", "Télécharger le SBOM";
        ScanAttestation => "in-toto attestation", "Attestation in-toto";
        ScanCsaf => "CSAF advisory", "Avis CSAF";
        ScanCycloneDx => "CycloneDX VEX", "VEX CycloneDX";
        ScanNoSbom => "This scan carries no SBOM: its inventory step produced none.",
            "Ce scan ne porte aucun SBOM : son étape d’inventaire n’en a pas produit.";

        // The triage history.
        HistoryPdf => "Export PDF", "Exporter PDF";
        HistoryOpenVex => "OpenVEX", "OpenVEX";
        HistoryOpenVexAria => "OpenVEX of scan #{{id}}", "OpenVEX du scan n° {{id}}";

        // A target's documents, beside its complete exports.
        TargetDocsTitle => "Posture and VEX", "Posture et VEX";
        TargetDocsHint => "The posture as a document — of the issues chosen above — and the triage decisions as OpenVEX and CSAF: every decision, whatever the choice above.",
            "La posture en document — des issues choisies ci-dessus — et les décisions de triage en OpenVEX et en CSAF : toutes les décisions, quel que soit le choix ci-dessus.";
        TargetPosture => "Posture (PDF)", "Posture (PDF)";
        TargetVex => "OpenVEX", "OpenVEX";
        TargetCsaf => "CSAF 2.0", "CSAF 2.0";

        // An image's latest SBOM.
        ImageLookupFailed => "This image's scans could not be read.", "Les scans de cette image n’ont pas pu être lus.";
        ImageNoCompleted => "This image has no completed scan among its latest 50, so there is no SBOM to download yet. A pending, running or failed scan has none.",
            "Cette image n’a aucun scan terminé parmi ses 50 derniers : il n’y a pas encore de SBOM à télécharger. Un scan en attente, en cours ou en échec n’en a pas.";
        ImageNoneOne => "The newest completed scan of this image carries no SBOM: its inventory step produced none. Open that scan to see why.",
            "Le dernier scan terminé de cette image ne porte aucun SBOM : son étape d’inventaire n’en a pas produit. Ouvrez ce scan pour en voir la raison.";
        ImageNoneOther => "None of the {{count}} newest completed scans of this image carries an SBOM: their inventory step produced none. Open one of them to see why.",
            "Aucun des {{count}} derniers scans terminés de cette image ne porte de SBOM : leur étape d’inventaire n’en a pas produit. Ouvrez l’un d’eux pour en voir la raison.";

        // The compliance screen's exports.
        ExportsTitle => "Exports and signatures", "Exports et signatures";
        ExportsHint => "The report covers the scope chosen above; the three advisories cover every target you see. Each document is signed by the platform’s key, which anybody may download to check it.",
            "Le rapport couvre le périmètre choisi ci-dessus ; les trois avis couvrent toutes les cibles que vous voyez. Chaque document est signé par la clé de la plateforme, que chacun peut télécharger pour le vérifier.";
        CompliancePdf => "Export Audit Report (PDF)", "Exporter le rapport d’audit (PDF)";
        AggregateOpenVex => "OpenVEX advisory", "Avis OpenVEX";
        AggregateCsaf => "CSAF 2.0", "CSAF 2.0";
        AggregateCycloneDx => "CycloneDX VEX", "VEX CycloneDX";
        Bundle => "Download the evidence bundle (ZIP)", "Télécharger le paquet de preuves (ZIP)";
        BundleHint => "The bundle gathers what an auditor asks for — the audit trail and its chain, the compliance summary, the gate’s policy and register, the statement of applicability — in one zip signed by the platform.",
            "Le paquet rassemble ce qu’un auditeur demande — la piste d’audit et sa chaîne, la synthèse de conformité, la politique et le registre de la barrière, la déclaration d’applicabilité — dans un zip signé par la plateforme.";
        PublicKey => "Cosign key (.pub)", "Clé Cosign (.pub)";
        VerifyOpen => "Verify the signature", "Vérifier la signature";

        // The signature check.
        VerifierTitle => "Cosign / Sigstore signature check", "Vérification de signature Cosign / Sigstore";
        VerifyHelp => "Check the ECDSA P-256 signature on an SBOM, an in-toto attestation or an evidence manifest, so that neither its contents nor its author can be disputed.",
            "Vérifiez la signature ECDSA P-256 d’un SBOM, d’une attestation in-toto ou d’un manifeste de preuves, pour que ni son contenu ni son auteur ne puissent être contestés.";
        Payload => "1. Signed document", "1. Document signé";
        PayloadFile => "Read the document from a file", "Lire le document depuis un fichier";
        Signature => "2. Signature (Base64)", "2. Signature (Base64)";
        SignatureFile => "Read the signature from a file", "Lire la signature depuis un fichier";
        KeyField => "3. PEM public key (optional — the platform’s own keys by default)", "3. Clé publique PEM (facultative — les clés de la plateforme par défaut)";
        FileUnreadable => "The file {{name}} could not be read as text.", "Le fichier {{name}} n’a pas pu être lu comme du texte.";
        VerifySubmit => "Check the integrity", "Vérifier l’intégrité";
        Verifying => "Checking…", "Vérification…";
        Authentic => "Valid — signed by this platform’s key.", "Valide — signé par la clé de cette plateforme.";
        Foreign => "Valid under the key you supplied. This proves the document matches that key, not that this platform signed it.",
            "Valide pour la clé que vous avez fournie. Cela prouve que le document correspond à cette clé, pas que cette plateforme l’a signé.";
        Invalid => "Not valid — the signature does not match.", "Non valide — la signature ne correspond pas.";
        VerifyMeta => "Algorithm: {{algorithm}} | Key ID: {{key}}", "Algorithme : {{algorithm}} | Identifiant de clé : {{key}}";
        NoKey => "none", "aucune";
        VerifyFailed => "Could not verify the signature:", "La signature n’a pas pu être vérifiée :";
        CosignEquivalent => "The equivalent Cosign command:", "La commande Cosign équivalente :";
        CosignFailed => "The equivalent Cosign command could not be read; the check above works without it:",
            "La commande Cosign équivalente n’a pas pu être lue ; la vérification ci-dessus fonctionne sans elle :";

        // The certified scope.
        ScopeTitle => "Certified scope", "Périmètre certifié";
        ScopeSubtitle => "What the management system’s certified scope covers, and how much of it carries current evidence. A tool measuring its own coverage always reports full coverage — this one measures against the scope document instead.",
            "Ce que le périmètre certifié du système de management couvre, et quelle part porte une preuve courante. Un outil qui mesure sa propre couverture annonce toujours cent pour cent — celui-ci mesure contre le document de périmètre.";
        ScopeStatement => "Scope statement", "Déclaration de périmètre";
        ScopeUndeclared => "Nobody has said how many assets the scope covers, so coverage here is measured against what this instance happens to hold. Set “Assets the certified scope covers” in the settings to make the gap visible.",
            "Personne n’a dit combien d’actifs le périmètre couvre : la couverture est donc mesurée contre ce que cette instance détient. Renseignez « Actifs couverts par le périmètre certifié » dans les réglages pour rendre l’écart visible.";
        ScopeUnaccounted => "{{count}} assets the scope claims that this instance holds no row for.", "{{count}} actifs revendiqués par le périmètre dont cette instance n’a aucune ligne.";
        ScopeUnaccountedHelp => "They cannot be scanned, cannot be counted, and no query here can notice them: they have no row to be missing from.",
            "Ils ne peuvent être ni scannés, ni comptés, et aucune requête ici ne peut les voir : ils n’ont pas de ligne d’où manquer.";
        ScopeDeclared => "assets declared", "actifs déclarés";
        ScopeNotDeclared => "undeclared", "non déclaré";
        ScopeInScope => "targets in scope", "cibles dans le périmètre";
        ScopeFresh => "with current evidence", "avec preuve courante";
        ScopeStale => "scanned, not lately", "scannées, pas récemment";
        ScopeNever => "never scanned", "jamais scannées";
        ScopeFreshShare => "{{share}} % of the declared scope carries current evidence", "{{share}} % du périmètre déclaré porte une preuve courante";
        ScopeRepositories => "Repositories", "Dépôts";
        ScopeContainers => "Images", "Images";
        ScopeNoRepository => "No repository is monitored.", "Aucun dépôt surveillé.";
        ScopeNoContainer => "No image is monitored.", "Aucune image surveillée.";
        ScopeReadOnly => "A security lead draws the scope; you read it.", "Un responsable sécurité trace le périmètre ; vous le lisez.";
        ScopeFootnote => "Nothing is in scope until somebody puts it there: a scope nobody has drawn is an undrawn scope, not the whole estate. Never scanned is counted apart from stale — a target scanned a year ago produced evidence once, one never scanned never has.",
            "Rien n’est dans le périmètre tant que personne ne l’y met : un périmètre que personne n’a tracé est un périmètre non tracé, pas le parc entier. Jamais scannée est compté à part de périmée — une cible scannée il y a un an a produit une preuve une fois, une cible jamais scannée n’en a jamais produit.";
        ScopeLoadFailed => "Could not load the certified scope.", "Le périmètre certifié n’a pas pu être chargé.";
        ScopeTargetsFailed => "Could not load the targets to choose from.", "Les cibles à choisir n’ont pas pu être chargées.";
        ScopeUpdateFailed => "The scope was not changed.", "Le périmètre n’a pas été modifié.";
        ScopeEntered => "{{name}} is now in the scope.", "{{name}} est maintenant dans le périmètre.";
        ScopeLeft => "{{name}} is no longer in the scope.", "{{name}} n’est plus dans le périmètre.";

        // The gate's verdict register.
        VerdictsTitle => "Verdict register", "Registre des verdicts";
        VerdictsSubtitle => "What the gate answered, newest first. A refusal is the only proof a control runs: “every target passes” does not distinguish a clean estate from a gate that has never stopped anything.",
            "Ce que la barrière a répondu, du plus récent au plus ancien. Un refus est la seule preuve qu’un contrôle s’exécute : « toutes les cibles passent » ne distingue pas un parc propre d’une barrière qui n’a jamais rien bloqué.";
        VerdictsLoaded => "verdicts loaded", "verdicts chargés";
        VerdictsRefused => "refusals", "refus";
        VerdictsRate => "refusal rate", "taux de refus";
        VerdictsRefusalsOnly => "Refusals only", "Refus seulement";
        ColTarget => "Target", "Cible";
        ColVerdict => "Verdict", "Verdict";
        ColExamined => "Examined", "Examinées";
        ColPolicy => "Policy", "Politique";
        ColAskedBy => "Asked by", "Demandé par";
        ColWhen => "When", "Quand";
        KindRepository => "Repository", "Dépôt";
        KindContainer => "Image", "Image";
        SourceTarget => "Target policy", "Politique de la cible";
        SourceGlobal => "Global policy", "Politique globale";
        SourceBuiltIn => "Built-in default", "Défaut intégré";
        Passed => "passed", "passé";
        Refused => "refused", "refusé";
        NothingToJudge => "nothing to judge", "rien à juger";
        InViolation => "{{count}} in violation", "{{count}} en violation";
        NoViolation => "no violation", "aucune violation";
        FailsAt => "fails at", "échoue à";
        RelaxationRefused => "relaxation requested, refused", "assouplissement demandé, refusé";
        Unattributed => "unattributed", "non attribué";
        VerdictsEmpty => "The gate has not answered yet.", "La barrière n’a pas encore répondu.";
        VerdictsEmptyRefusals => "The gate has refused nothing in this window.", "La barrière n’a rien refusé sur cette fenêtre.";
        VerdictsFootnote => "Verdicts are kept for the evidence retention window. A “passed” verdict over zero examined issues is shown as such: it proves nothing but the absence of anything to judge.",
            "Les verdicts sont conservés selon la fenêtre de rétention des preuves. Un verdict « passé » sur zéro issue examinée est affiché comme tel : il ne prouve rien d’autre que l’absence de matière.";
        VerdictsLoadFailed => "Could not load the verdict register.", "Le registre des verdicts n’a pas pu être chargé.";
        VerdictsMore => "Load the next page", "Charger la suite";
        VerdictsMoreFailed => "The next page could not be loaded:", "La page suivante n’a pas pu être chargée :";

        // The menu.
        MenuScope => "Certified scope", "Périmètre certifié";
        MenuVerdicts => "Verdict register", "Registre des verdicts";
    }
}
