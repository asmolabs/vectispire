//! The checklist screens' words — the templates, a project's checklist, its contacts, its rules and the
//! cells a sign-off cannot write — in English and in French, from Angular's `checklist_templates.*`,
//! `project_checklist.*`, `checklist_contacts.*`, `checklist_rules.*` and `checklist_cells.*`, each
//! variant's doc its key (generated from `public/i18n/{en,fr}.json`), and the few this interface adds,
//! marked `(new)`. **Each word is written with both languages or not at all.**

words! {
    /// A word of the checklist screens.
    pub enum Words {
        /// `checklist_templates.title`
        TTitle => "Checklist templates", "Modèles de checklists";
        /// `checklist_templates.subtitle`
        TSubtitle => "Your organisation's security checklists, imported from its own workbooks. A workbook becomes a draft; its layout and answer words are confirmed on the sheet itself, its lines paired with the previous version, and only then is it published for projects to answer.", "Les checklists de sécurité de votre organisation, importées depuis ses propres classeurs. Un classeur devient un brouillon ; sa disposition et ses mots de réponse sont confirmés sur la feuille elle-même, ses lignes appariées avec la version précédente, et c'est seulement ensuite qu'il est publié pour que les projets y répondent.";
        /// `checklist_templates.error_load`
        TErrorLoad => "Could not load the checklist templates.", "Impossible de charger les modèles de checklists.";
        /// `checklist_templates.import_title`
        TImportTitle => "Import a workbook", "Importer un classeur";
        /// `checklist_templates.import_explain`
        TImportExplain => "The .xlsx is sent as it is and becomes the template's next version, as a draft: nothing is published in one step. A template has at most one draft at a time.", "Le .xlsx est envoyé tel quel et devient la version suivante du modèle, en brouillon : rien n'est publié en une étape. Un modèle a au plus un brouillon à la fois.";
        /// `checklist_templates.field_slug`
        TFieldSlug => "Template slug", "Identifiant du modèle";
        /// `checklist_templates.slug_placeholder`
        TSlugPlaceholder => "release-checklist", "checklist-livraison";
        /// `checklist_templates.slug_new_hint`
        TSlugNewHint => "A new slug creates the template: 1 to 64 lowercase letters, digits and inner hyphens.", "Un nouvel identifiant crée le modèle : de 1 à 64 minuscules, chiffres et tirets intérieurs.";
        /// `checklist_templates.slug_existing_hint`
        TSlugExistingHint => "This template exists: the workbook becomes its next version.", "Ce modèle existe : le classeur devient sa version suivante.";
        /// `checklist_templates.field_name`
        TFieldName => "Template name", "Nom du modèle";
        /// `checklist_templates.field_label`
        TFieldLabel => "Version label", "Libellé de la version";
        /// `checklist_templates.label_placeholder`
        TLabelPlaceholder => "2026 edition", "Édition 2026";
        /// `checklist_templates.field_file`
        TFieldFile => "Workbook (.xlsx)", "Classeur (.xlsx)";
        /// `checklist_templates.file_hint`
        TFileHint => "At most 10 MB. Macro-enabled workbooks (.xlsm) and the binary format are refused.", "10 Mo au plus. Les classeurs à macros (.xlsm) et le format binaire sont refusés.";
        /// `checklist_templates.too_large`
        TTooLarge => "The request body is larger than the {{limit}} bytes this route accepts.", "Le corps de la requête dépasse les {{limit}} octets que cette route accepte.";
        /// `checklist_templates.error_import`
        TErrorImport => "Could not import the workbook.", "Impossible d'importer le classeur.";
        /// `checklist_templates.import_btn`
        TImportBtn => "Import as a draft", "Importer en brouillon";
        /// `checklist_templates.imported_notice`
        TImportedNotice => "Version {{ordinal}} of \"{{slug}}\" imported as a draft. Confirm its layout below.", "Version {{ordinal}} de « {{slug}} » importée en brouillon. Confirmez sa disposition ci-dessous.";
        /// (new) the package form's title
        TPackageTitle => "Install a checklist package", "Installer un paquet de checklist";
        /// (new)
        TPackageExplain => "A package is one .json file that carries the workbook with its layout, the proofs its lines ask for and the rules that measure them. It becomes the template's next version, as a draft with nothing left to fill in; publishing it stays a separate step.", "Un paquet est un seul fichier .json qui porte le classeur avec sa disposition, les preuves que ses lignes demandent et les règles qui les mesurent. Il devient la version suivante du modèle, en brouillon sans rien à remplir ; le publier reste une étape à part.";
        /// (new)
        TPackageFile => "Package (.json)", "Paquet (.json)";
        /// (new)
        TPackageBtn => "Install as a draft", "Installer en brouillon";
        /// (new)
        TPackageInstalledNotice => "Version {{ordinal}} of \"{{slug}}\" installed as a draft, its layout confirmed and {{rules}} of its lines measured. Review it below, then have it published.", "Version {{ordinal}} de « {{slug}} » installée en brouillon, sa disposition confirmée et {{rules}} de ses lignes mesurées. Relisez-la ci-dessous, puis faites-la publier.";
        /// `checklist_templates.list_title`
        TListTitle => "Templates", "Modèles";
        /// `checklist_templates.none`
        TNone => "No checklist template yet.", "Aucun modèle de checklist pour l'instant.";
        /// `checklist_templates.created_by`
        TCreatedBy => "created by {{who}}", "créé par {{who}}";
        /// `checklist_templates.new_version_btn`
        TNewVersionBtn => "New version from a workbook", "Nouvelle version depuis un classeur";
        /// `checklist_templates.col_version`
        TColVersion => "Version", "Version";
        /// `checklist_templates.col_status`
        TColStatus => "Status", "Statut";
        /// `checklist_templates.col_items`
        TColItems => "Items", "Lignes";
        /// `checklist_templates.col_imported`
        TColImported => "Imported", "Importée";
        /// `checklist_templates.col_published`
        TColPublished => "Published", "Publiée";
        /// `checklist_templates.col_retired`
        TColRetired => "Retired", "Retirée";
        /// `checklist_templates.open_btn`
        TOpenBtn => "Open", "Ouvrir";
        /// `checklist_templates.aria_open`
        TAriaOpen => "Open version {{ordinal}} of {{slug}}", "Ouvrir la version {{ordinal}} de {{slug}}";
        /// `checklist_templates.panel_title`
        TPanelTitle => "{{slug}}, version {{ordinal}}", "{{slug}}, version {{ordinal}}";
        /// `checklist_templates.reload_btn`
        TReloadBtn => "Reload the version", "Recharger la version";
        /// `checklist_templates.revision`
        TRevision => "Revision", "Révision";
        /// `checklist_templates.workbook`
        TWorkbook => "Workbook", "Classeur";
        /// `checklist_templates.workbook_value`
        TWorkbookValue => "{{size}} bytes, sha256 {{sha}}", "{{size}} octets, sha256 {{sha}}";
        /// `checklist_templates.previous`
        TPrevious => "Paired with version", "Appariée avec la version";
        /// `checklist_templates.derived_from`
        TDerivedFrom => "derived from version {{ordinal}}", "dérivée de la version {{ordinal}}";
        /// `checklist_templates.authors`
        TAuthors => "Written by", "Écrite par";
        /// `checklist_templates.offers_na`
        TOffersNa => "Offers not applicable", "Propose « non applicable »";
        /// `checklist_templates.sheet_title`
        TSheetTitle => "The sheet", "La feuille";
        /// `checklist_templates.field_sheet`
        TFieldSheet => "Sheet", "Feuille";
        /// `checklist_templates.column_header_row`
        TColumnHeaderRow => "Column header row found by the reader: {{row}}", "Ligne d'en-têtes de colonnes trouvée par le lecteur : {{row}}";
        /// `checklist_templates.grid_legend`
        TGridLegend => "Blue: the item rows of the columns the layout names. Amber: the header cells. A column head names the field it holds; ƒ marks a formula.", "Bleu : les lignes d'items des colonnes que la disposition nomme. Ambre : les cellules d'en-tête. L'en-tête d'une colonne nomme le champ qu'elle porte ; ƒ signale une formule.";
        /// `checklist_templates.cells_truncated`
        TCellsTruncated => "The sheet has more cells than the preview shows: only the first 20,000 are drawn.", "La feuille a plus de cellules que l'aperçu n'en montre : seules les 20 000 premières sont dessinées.";
        /// `checklist_templates.grid_caption`
        TGridCaption => "Cells of sheet {{sheet}}", "Cellules de la feuille {{sheet}}";
        /// `checklist_templates.layout_confirmed_title`
        TLayoutConfirmedTitle => "Layout (confirmed)", "Disposition (confirmée)";
        /// `checklist_templates.layout_proposed_title`
        TLayoutProposedTitle => "Layout (proposed by the reader, not confirmed)", "Disposition (proposée par le lecteur, non confirmée)";
        /// `checklist_templates.layout_explain`
        TLayoutExplain => "The reader proposed these from the workbook's structure — validation ranges, merged cells, runs of filled rows — never from its words. Check each column letter and each header cell against the grid, correct what is wrong, name the answer words, then confirm.", "Le lecteur les a proposées à partir de la structure du classeur — plages de validation, cellules fusionnées, suites de lignes remplies — jamais à partir de ses mots. Vérifiez chaque lettre de colonne et chaque cellule d'en-tête sur la grille, corrigez ce qui est faux, nommez les mots de réponse, puis confirmez.";
        /// `checklist_templates.first_row`
        TFirstRow => "First item row", "Première ligne d'items";
        /// `checklist_templates.last_row`
        TLastRow => "Last item row", "Dernière ligne d'items";
        /// `checklist_templates.header_title`
        THeaderTitle => "Header cells", "Cellules d'en-tête";
        /// `checklist_templates.header_explain`
        THeaderExplain => "Each entry is a label cell the renderer leaves alone and a value cell it writes. Leave both empty when the template has no such entry.", "Chaque entrée est une cellule de libellé que le rendu laisse en place et une cellule de valeur qu'il écrit. Laissez les deux vides quand le modèle n'a pas cette entrée.";
        /// `checklist_templates.header_label_cell`
        THeaderLabelCell => "Label cell", "Cellule du libellé";
        /// `checklist_templates.header_value_cell`
        THeaderValueCell => "Value cell", "Cellule de la valeur";
        /// `checklist_templates.words_title`
        TWordsTitle => "Answer words", "Mots de réponse";
        /// `checklist_templates.words_explain`
        TWordsExplain => "The template's own words, whatever its language: which one means yes, which one no, and — only if this version offers it — which one means not applicable.", "Les mots du modèle lui-même, quelle que soit sa langue : lequel veut dire oui, lequel non et — seulement si cette version le propose — lequel veut dire non applicable.";
        /// `checklist_templates.words_offered`
        TWordsOffered => "The answer list offers:", "La liste de réponses propose :";
        /// `checklist_templates.words_none`
        TWordsNone => "The reader found no answer list it could read: type the template's words.", "Le lecteur n'a trouvé aucune liste de réponses lisible : saisissez les mots du modèle.";
        /// `checklist_templates.word_yes`
        TWordYes => "Word for yes", "Mot pour oui";
        /// `checklist_templates.word_no`
        TWordNo => "Word for no", "Mot pour non";
        /// `checklist_templates.word_offers_na`
        TWordOffersNa => "Offer not applicable", "Proposer « non applicable »";
        /// `checklist_templates.word_na`
        TWordNa => "Word for not applicable", "Mot pour non applicable";
        /// `checklist_templates.word_na_hint`
        TWordNaHint => "When the list has no such word, type one: the document will carry it, and the template's list is left as it is. A not applicable answer always needs its justification.", "Quand la liste n'a pas ce mot, saisissez-en un : le document le portera, et la liste du modèle reste telle quelle. Une réponse « non applicable » exige toujours sa justification.";
        /// `checklist_templates.confirm_layout_btn`
        TConfirmLayoutBtn => "Confirm the layout", "Confirmer la disposition";
        /// `checklist_templates.confirm_clears_pairs`
        TConfirmClearsPairs => "Confirming again reads the items anew and clears the pairs made by hand.", "Confirmer à nouveau relit les items et efface les appariements faits à la main.";
        /// `checklist_templates.item_rows`
        TItemRows => "Item rows", "Lignes d'items";
        /// `checklist_templates.items_title`
        TItemsTitle => "Items read ({{count}})", "Items lus ({{count}})";
        /// `checklist_templates.col_row`
        TColRow => "Row", "Ligne";
        /// `checklist_templates.col_evidence`
        TColEvidence => "Proof asked", "Preuve demandée";
        /// `checklist_templates.evidence_explain`
        TEvidenceExplain => "Say what proof a yes needs before a project's checklist can be submitted: none, a link or a file, or a file — and, for a proof that expires, for how many months it holds, 1 to 120; left empty, it does not expire. Only the lines you change are sent, on the revision on screen, and you become one of the draft's authors.", "Dites quelle preuve un oui demande avant que la checklist d'un projet puisse être soumise : aucune, un lien ou un fichier, ou un fichier — et, pour une preuve qui expire, combien de mois elle vaut, de 1 à 120 ; laissée vide, elle n'expire pas. Seules les lignes que vous modifiez sont envoyées, sur la révision affichée, et vous devenez l'un des auteurs du brouillon.";
        /// `checklist_templates.evidence_kind_field`
        TEvidenceKindField => "Proof asked by the item of row {{row}}", "Preuve demandée par l'item de la ligne {{row}}";
        /// `checklist_templates.evidence_months_field`
        TEvidenceMonthsField => "Months a proof of the item of row {{row}} holds", "Mois de validité d'une preuve de l'item de la ligne {{row}}";
        /// `checklist_templates.evidence_months_placeholder`
        TEvidenceMonthsPlaceholder => "months", "mois";
        /// `checklist_templates.evidence_kind_none`
        TEvidenceKindNone => "None", "Aucune";
        /// `checklist_templates.evidence_kind_link_or_file`
        TEvidenceKindLinkOrFile => "Link or file", "Lien ou fichier";
        /// `checklist_templates.evidence_kind_file`
        TEvidenceKindFile => "File", "Fichier";
        /// `checklist_templates.evidence_validity`
        TEvidenceValidity => "valid {{months}} months", "valable {{months}} mois";
        /// `checklist_templates.save_evidence_btn_one`
        TSaveEvidenceBtnOne => "Save the proof asked ({{count}} changed)", "Enregistrer la preuve demandée ({{count}} modifiée)";
        /// `checklist_templates.save_evidence_btn_other`
        TSaveEvidenceBtnOther => "Save the proof asked ({{count}} changed)", "Enregistrer la preuve demandée ({{count}} modifiées)";
        /// `checklist_templates.evidence_saved_one`
        TEvidenceSavedOne => "Proof asked set on {{count}} item.", "Preuve demandée fixée sur {{count}} item.";
        /// `checklist_templates.evidence_saved_other`
        TEvidenceSavedOther => "Proof asked set on {{count}} items.", "Preuve demandée fixée sur {{count}} items.";
        /// `checklist_templates.problem_evidence_months`
        TProblemEvidenceMonths => "A validity is a whole number of months from {{min}} to {{max}}, or left empty for a proof that does not expire.", "Une validité est un nombre entier de mois de {{min}} à {{max}}, ou laissée vide pour une preuve qui n'expire pas.";
        /// `checklist_templates.error_evidence`
        TErrorEvidence => "Could not set the proof the items ask for.", "Impossible de fixer la preuve que les items demandent.";
        /// `checklist_templates.column_id`
        TColumnId => "Identifier", "Identifiant";
        /// `checklist_templates.column_domain`
        TColumnDomain => "Domain", "Domaine";
        /// `checklist_templates.column_objective`
        TColumnObjective => "Objective", "Objectif";
        /// `checklist_templates.column_control`
        TColumnControl => "Control", "Contrôle";
        /// `checklist_templates.column_contact`
        TColumnContact => "Contact", "Contact";
        /// `checklist_templates.column_kpi`
        TColumnKpi => "KPI", "KPI";
        /// `checklist_templates.column_answer`
        TColumnAnswer => "Answer", "Réponse";
        /// `checklist_templates.column_comment`
        TColumnComment => "Comment", "Commentaire";
        /// `checklist_templates.header_date`
        THeaderDate => "Date", "Date";
        /// `checklist_templates.header_product`
        THeaderProduct => "Product", "Produit";
        /// `checklist_templates.header_author`
        THeaderAuthor => "Author", "Auteur";
        /// `checklist_templates.status_draft`
        TStatusDraft => "Draft", "Brouillon";
        /// `checklist_templates.status_published`
        TStatusPublished => "Published", "Publiée";
        /// `checklist_templates.status_retired`
        TStatusRetired => "Retired", "Retirée";
        /// `checklist_templates.change_unchanged`
        TChangeUnchanged => "Unchanged", "Inchangé";
        /// `checklist_templates.change_changed`
        TChangeChanged => "Changed", "Modifié";
        /// `checklist_templates.change_added`
        TChangeAdded => "Added", "Ajouté";
        /// `checklist_templates.change_removed`
        TChangeRemoved => "Removed", "Supprimé";
        /// `checklist_templates.refusal_not_draft`
        TRefusalNotDraft => "This version is no longer a draft: it is published or retired, and a published version never changes. To change it, derive a new draft from the published version.", "Cette version n'est plus un brouillon : elle est publiée ou retirée, et une version publiée ne change jamais. Pour la modifier, dérivez un nouveau brouillon de la version publiée.";
        /// `checklist_templates.refusal_no_layout`
        TRefusalNoLayout => "This draft has no confirmed layout, so it has no items yet: confirm its layout first.", "Ce brouillon n'a pas de disposition confirmée, donc encore aucun item : confirmez d'abord sa disposition.";
        /// `checklist_templates.refusal_changed`
        TRefusalChanged => "This version changed since you read it: you had revision {{revision}} on screen, and somebody else has edited, published or retired it since. Nothing was written over their change. Reload it, look at what changed, then try again.", "Cette version a changé depuis que vous l'avez lue : vous aviez la révision {{revision}} à l'écran, et quelqu'un d'autre l'a modifiée, publiée ou retirée depuis. Rien n'a été écrit par-dessus sa modification. Rechargez-la, regardez ce qui a changé, puis recommencez.";
        /// `checklist_templates.refusal_four_eyes_publish`
        TRefusalFourEyesPublish => "You wrote this draft — you imported or derived it, confirmed its layout, paired its items or set what proof its lines ask for. Four-eyes approval is on, so a second person must publish it: another platform governor, administrator or CISO who did not write it. Written by: {{authors}}.", "Vous avez écrit ce brouillon — vous l'avez importé ou dérivé, avez confirmé sa disposition, apparié ses items ou fixé la preuve que ses lignes demandent. La double validation est active : une deuxième personne doit le publier, un autre gouverneur de la plateforme, administrateur ou RSSI qui ne l'a pas écrit. Écrit par : {{authors}}.";
        /// `checklist_templates.refusal_four_eyes_retire`
        TRefusalFourEyesRetire => "You wrote this version. Four-eyes approval is on, so a second person must retire it: another platform governor, administrator or CISO who did not write it. Written by: {{authors}}.", "Vous avez écrit cette version. La double validation est active : une deuxième personne doit la retirer, un autre gouverneur de la plateforme, administrateur ou RSSI qui ne l'a pas écrite. Écrite par : {{authors}}.";
        /// `checklist_templates.refusal_retired`
        TRefusalRetired => "This version is already retired. Reload it to see where it stands.", "Cette version est déjà retirée. Rechargez-la pour voir où elle en est.";
        /// `checklist_templates.refusal_has_draft`
        TRefusalHasDraft => "This template already has a draft, and it has one at a time: publish that draft or set it aside before importing or deriving another version.", "Ce modèle a déjà un brouillon, et il n'en a qu'un à la fois : publiez ce brouillon ou mettez-le de côté avant d'importer ou de dériver une autre version.";
        /// `checklist_templates.refusal_not_published`
        TRefusalNotPublished => "A new draft is derived from a published version only, and this one is a draft or retired. Derive it from the template's published version instead.", "Un nouveau brouillon se dérive d'une version publiée uniquement, et celle-ci est un brouillon ou retirée. Dérivez-le plutôt de la version publiée du modèle.";
        /// `checklist_templates.refusal_nothing_to_pair`
        TRefusalNothingToPair => "This draft follows no published version, so there is nothing to pair its items with: every item is new.", "Ce brouillon ne suit aucune version publiée : il n'y a rien avec quoi apparier ses items, tous sont nouveaux.";
        /// `checklist_templates.refusal_unrenderable`
        TRefusalUnrenderable => "No sign-off could fill this draft's workbook in, so it was not published: cells Vectispire writes an answer, a comment or a header value into hold a formula other cells depend on — {{cells}}. In the workbook, un-share the formula — give each cell its own formula, or move it out of the cells the layout writes — then set this draft aside and import the corrected workbook as a new version.", "Aucune approbation ne pourrait remplir le classeur de ce brouillon : il n'a pas été publié. Des cellules où Vectispire écrit une réponse, un commentaire ou une valeur d'en-tête portent une formule dont d'autres cellules dépendent — {{cells}}. Dans le classeur, cessez de partager la formule — donnez à chaque cellule sa propre formule, ou sortez-la des cellules que la disposition écrit — puis mettez ce brouillon de côté et importez le classeur corrigé comme nouvelle version.";
        /// `checklist_templates.problem_sheet`
        TProblemSheet => "Name the sheet the checklist is on.", "Nommez la feuille qui porte la checklist.";
        /// `checklist_templates.problem_required`
        TProblemRequired => "Name the control, answer and comment columns: without them no item can be read nor an answer written.", "Nommez les colonnes contrôle, réponse et commentaire : sans elles, aucun item ne peut être lu ni aucune réponse écrite.";
        /// `checklist_templates.problem_letters`
        TProblemLetters => "A column is named by its letters, from A to XFD.", "Une colonne se nomme par ses lettres, de A à XFD.";
        /// `checklist_templates.problem_rows`
        TProblemRows => "Name the first and the last item rows, the first at most the last.", "Nommez la première et la dernière ligne d'items, la première au plus égale à la dernière.";
        /// `checklist_templates.problem_header`
        TProblemHeader => "A header entry names both cells — its label and its value, such as B3 — or neither.", "Une entrée d'en-tête nomme ses deux cellules — son libellé et sa valeur, comme B3 — ou aucune.";
        /// `checklist_templates.problem_words`
        TProblemWords => "Map the template's answer words to yes and no.", "Associez les mots de réponse du modèle à oui et à non.";
        /// `checklist_templates.problem_not_applicable`
        TProblemNotApplicable => "Name the word for not applicable, or stop offering it.", "Nommez le mot pour non applicable, ou cessez de le proposer.";
        /// `checklist_templates.pairing_title`
        TPairingTitle => "Pairing with the previous version", "Appariement avec la version précédente";
        /// `checklist_templates.pairing_none`
        TPairingNone => "No published version precedes this one: every item is new.", "Aucune version publiée ne précède celle-ci : chaque item est nouveau.";
        /// `checklist_templates.pairing_explain`
        TPairingExplain => "Each item against version {{ordinal}}: an unchanged item carries a project's answer as it is, a changed one carries it to be confirmed, an added one starts unanswered, a removed one's answer stays where it was given.", "Chaque item comparé à la version {{ordinal}} : un item inchangé reporte la réponse d'un projet telle quelle, un item modifié la reporte à confirmer, un item ajouté commence sans réponse, la réponse d'un item supprimé reste là où elle a été donnée.";
        /// `checklist_templates.count_unchanged_one`
        TCountUnchangedOne => "{{count}} unchanged", "{{count}} inchangé";
        /// `checklist_templates.count_unchanged_other`
        TCountUnchangedOther => "{{count}} unchanged", "{{count}} inchangés";
        /// `checklist_templates.count_changed_one`
        TCountChangedOne => "{{count}} changed", "{{count}} modifié";
        /// `checklist_templates.count_changed_other`
        TCountChangedOther => "{{count}} changed", "{{count}} modifiés";
        /// `checklist_templates.count_added_one`
        TCountAddedOne => "{{count}} added", "{{count}} ajouté";
        /// `checklist_templates.count_added_other`
        TCountAddedOther => "{{count}} added", "{{count}} ajoutés";
        /// `checklist_templates.count_removed_one`
        TCountRemovedOne => "{{count}} removed", "{{count}} supprimé";
        /// `checklist_templates.count_removed_other`
        TCountRemovedOther => "{{count}} removed", "{{count}} supprimés";
        /// `checklist_templates.col_change`
        TColChange => "Change", "Changement";
        /// `checklist_templates.col_this_version`
        TColThisVersion => "This version", "Cette version";
        /// `checklist_templates.col_previous_version`
        TColPreviousVersion => "Previous version", "Version précédente";
        /// `checklist_templates.paired_by_hand`
        TPairedByHand => "Paired by hand", "Apparié à la main";
        /// `checklist_templates.unpair_btn`
        TUnpairBtn => "Unpair", "Désapparier";
        /// `checklist_templates.pair_added`
        TPairAdded => "Added item", "Item ajouté";
        /// `checklist_templates.pair_removed`
        TPairRemoved => "Is the removed item", "Est l'item supprimé";
        /// `checklist_templates.pair_btn`
        TPairBtn => "Pair them", "Les apparier";
        /// `checklist_templates.pair_explain`
        TPairExplain => "Pair an added item with a removed one when they are the same control, reworded: the new item takes the old key, and a project's answer follows it, to be confirmed.", "Appariez un item ajouté avec un item supprimé quand c'est le même contrôle, reformulé : le nouvel item prend l'ancienne clé, et la réponse d'un projet le suit, à confirmer.";
        /// `checklist_templates.publish_explain`
        TPublishExplain => "Publishing makes this version what projects open their checklists on. A published version never changes: a new word, layout or binding is a new version, derived from it.", "Publier fait de cette version celle sur laquelle les projets ouvrent leurs checklists. Une version publiée ne change jamais : un nouveau mot, une nouvelle disposition ou une nouvelle liaison fait une nouvelle version, dérivée d'elle.";
        /// `checklist_templates.publish_four_eyes`
        TPublishFourEyes => "You wrote this draft, and four-eyes approval is on: it has to be published by a security lead (platform governor, administrator or CISO) who did not write it.", "Vous avez écrit ce brouillon et la double validation est active : il doit être publié par un responsable sécurité (gouverneur de la plateforme, administrateur ou RSSI) qui ne l'a pas écrit.";
        /// `checklist_templates.publish_needs_layout`
        TPublishNeedsLayout => "Confirm the layout before publishing: a draft without one has no items.", "Confirmez la disposition avant de publier : un brouillon sans disposition n'a aucun item.";
        /// `checklist_templates.confirm_publish`
        TConfirmPublish => "Publish revision {{revision}}, as shown on this page?", "Publier la révision {{revision}}, telle qu'affichée sur cette page ?";
        /// `checklist_templates.confirm_set_aside`
        TConfirmSetAside => "Set this draft aside? It will never be published.", "Écarter ce brouillon ? Il ne sera jamais publié.";
        /// `checklist_templates.confirm_retire`
        TConfirmRetire => "Retire this version? No new checklist will open on it; those already on it stay readable.", "Retirer cette version ? Aucune nouvelle checklist ne s'ouvrira dessus ; celles qui l'utilisent restent lisibles.";
        /// `checklist_templates.publish_btn`
        TPublishBtn => "Publish revision {{revision}}", "Publier la révision {{revision}}";
        /// `checklist_templates.set_aside_btn`
        TSetAsideBtn => "Set the draft aside", "Écarter le brouillon";
        /// `checklist_templates.derive_label`
        TDeriveLabel => "Label of the new version", "Libellé de la nouvelle version";
        /// `checklist_templates.derive_btn`
        TDeriveBtn => "Derive a new draft", "Dériver un nouveau brouillon";
        /// `checklist_templates.retire_btn`
        TRetireBtn => "Retire", "Retirer";
        /// `checklist_templates.derive_explain`
        TDeriveExplain => "A derived draft keeps this version's workbook, layout and items, and is paired with this version.", "Un brouillon dérivé garde le classeur, la disposition et les items de cette version, et est apparié avec elle.";
        /// `checklist_templates.error_preview`
        TErrorPreview => "Could not load the version.", "Impossible de charger la version.";
        /// `checklist_templates.error_layout`
        TErrorLayout => "Could not confirm the layout.", "Impossible de confirmer la disposition.";
        /// `checklist_templates.error_pairs`
        TErrorPairs => "Could not record the pairs.", "Impossible d'enregistrer les appariements.";
        /// `checklist_templates.error_derive`
        TErrorDerive => "Could not derive a new version.", "Impossible de dériver une nouvelle version.";
        /// `checklist_templates.error_act`
        TErrorAct => "The server refused.", "Le serveur a refusé.";
        /// `checklist_templates.layout_confirmed_one`
        TLayoutConfirmedOne => "Layout confirmed: {{count}} item read.", "Disposition confirmée : {{count}} item lu.";
        /// `checklist_templates.layout_confirmed_other`
        TLayoutConfirmedOther => "Layout confirmed: {{count}} items read.", "Disposition confirmée : {{count}} items lus.";
        /// `checklist_templates.layout_confirmed_unpaired_one`
        TLayoutConfirmedUnpairedOne => "Layout confirmed: {{count}} item read. The pairs made by hand were cleared — make them again if they still hold.", "Disposition confirmée : {{count}} item lu. Les appariements faits à la main ont été effacés — refaites-les s'ils valent toujours.";
        /// `checklist_templates.layout_confirmed_unpaired_other`
        TLayoutConfirmedUnpairedOther => "Layout confirmed: {{count}} items read. The pairs made by hand were cleared — make them again if they still hold.", "Disposition confirmée : {{count}} items lus. Les appariements faits à la main ont été effacés — refaites-les s'ils valent toujours.";
        /// `checklist_templates.derived_notice`
        TDerivedNotice => "Version {{ordinal}} derived as a draft from version {{from}}.", "Version {{ordinal}} dérivée en brouillon de la version {{from}}.";
        /// `checklist_templates.published_notice`
        TPublishedNotice => "Version {{ordinal}} published.", "Version {{ordinal}} publiée.";
        /// `checklist_templates.set_aside_notice`
        TSetAsideNotice => "Draft {{ordinal}} set aside.", "Brouillon {{ordinal}} écarté.";
        /// `checklist_templates.retired_notice`
        TRetiredNotice => "Version {{ordinal}} retired: no new checklist opens on it.", "Version {{ordinal}} retirée : aucune nouvelle checklist ne s'ouvre dessus.";
        /// `checklist_templates.col_rule`
        TColRule => "Measured by", "Mesurée par";
        /// `checklist_templates.rule_none`
        TRuleNone => "No rule", "Aucune règle";
        /// `checklist_templates.rule_pending`
        TRulePending => "Not saved", "Non enregistrée";
        /// `checklist_templates.aria_undo_rule`
        TAriaUndoRule => "Undo the rule change on row {{row}}", "Annuler le changement de règle de la ligne {{row}}";
        /// `checklist_templates.rule_change_btn`
        TRuleChangeBtn => "Change the rule", "Changer la règle";
        /// `checklist_templates.rule_bind_btn`
        TRuleBindBtn => "Bind a rule", "Lier une règle";
        /// `checklist_templates.aria_edit_rule`
        TAriaEditRule => "Rule of row {{row}}", "Règle de la ligne {{row}}";
        /// `checklist_templates.rules_title`
        TRulesTitle => "What each line is measured by", "Ce qui mesure chaque ligne";
        /// `checklist_templates.rules_explain`
        TRulesExplain => "A line bound to a rule is measured on every project from the evidence Vectispire recorded — scans, imports — and people still answer it: the measurement stands beside the answer. The binding is part of the line: a line whose rule moved is changed against the previous version. Keep a rule per line, then save: only the lines changed are sent.", "Une ligne liée à une règle est mesurée sur chaque projet à partir des preuves que Vectispire a enregistrées — analyses, imports — et des personnes y répondent toujours : la mesure se tient à côté de la réponse. La liaison fait partie de la ligne : une ligne dont la règle a changé est modifiée par rapport à la version précédente. Gardez une règle par ligne, puis enregistrez : seules les lignes modifiées sont envoyées.";
        /// `checklist_templates.rules_read_only`
        TRulesReadOnly => "The rule each line is measured by is bound on a draft whose layout is confirmed, by a security lead. A published version never changes: derive a new one to bind other rules.", "La règle qui mesure chaque ligne se lie sur un brouillon dont la disposition est confirmée, par un responsable sécurité. Une version publiée ne change jamais : dérivez-en une nouvelle pour lier d'autres règles.";
        /// `checklist_templates.save_rules_btn`
        TSaveRulesBtn => "Save the rules ({{count}})", "Enregistrer les règles ({{count}})";
        /// `checklist_templates.rules_saved_one`
        TRulesSavedOne => "Rules saved on {{count}} line.", "Règles enregistrées sur {{count}} ligne.";
        /// `checklist_templates.rules_saved_other`
        TRulesSavedOther => "Rules saved on {{count}} lines.", "Règles enregistrées sur {{count}} lignes.";
        /// `checklist_templates.error_rules`
        TErrorRules => "Could not save the rules.", "Impossible d'enregistrer les règles.";
        /// `checklist_templates.rule_editor_title`
        TRuleEditorTitle => "The rule of row {{row}}", "La règle de la ligne {{row}}";
        /// `checklist_templates.rule_control`
        TRuleControl => "Control", "Contrôle";
        /// `checklist_templates.rule_kpi`
        TRuleKpi => "KPI, as the template writes it", "Indicateur, tel que le modèle l’écrit";
        /// `checklist_templates.rule_no_kpi`
        TRuleNoKpi => "The template states no KPI for this line.", "Le modèle n'indique aucun indicateur pour cette ligne.";
        /// `checklist_templates.rule_kpi_hint`
        TRuleKpiHint => "The KPI stays text: no number is read out of it. Compare it with what the rule measures, below, before keeping the rule.", "L'indicateur reste du texte : aucun nombre n'en est extrait. Comparez-le à ce que la règle mesure, ci-dessous, avant de garder la règle.";
        /// `checklist_templates.rule_measures`
        TRuleMeasures => "What the rule measures", "Ce que la règle mesure";
        /// `checklist_templates.rule_unbound_explain`
        TRuleUnboundExplain => "No rule: people answer the line, and nothing is measured beside it.", "Aucune règle : des personnes répondent à la ligne, et rien n’est mesuré à côté.";
        /// `checklist_templates.rule_incomplete`
        TRuleIncomplete => "The rule is not complete yet: each of its parameters is stated, none is assumed.", "La règle n'est pas encore complète : chacun de ses paramètres est indiqué, aucun n'est supposé.";
        /// `checklist_templates.rule_field_kind`
        TRuleFieldKind => "Measured by", "Mesurée par";
        /// `checklist_templates.rule_select_none`
        TRuleSelectNone => "No rule", "Aucune règle";
        /// `checklist_templates.rule_preset_secrets_btn`
        TRulePresetSecretsBtn => "Preset: secrets at zero", "Préréglage : secrets à zéro";
        /// `checklist_templates.rule_field_max_age`
        TRuleFieldMaxAge => "Maximum age of the evidence, in days", "Âge maximal des preuves, en jours";
        /// `checklist_templates.rule_max_age_hint`
        TRuleMaxAgeHint => "{{min}} to {{max}}. Older evidence is no data, never a pass. Seven days are proposed; nothing else is.", "De {{min}} à {{max}}. Une preuve plus ancienne n'est pas une donnée, jamais une réussite. Sept jours sont proposés ; rien d'autre ne l'est.";
        /// `checklist_templates.rule_schedule_legend`
        TRuleScheduleLegend => "The repository's schedule", "La planification du dépôt";
        /// `checklist_templates.rule_schedule_yes`
        TRuleScheduleYes => "Must run at least as often as the maximum age", "Doit s'exécuter au moins aussi souvent que l'âge maximal";
        /// `checklist_templates.rule_schedule_no`
        TRuleScheduleNo => "Is not checked", "N'est pas vérifiée";
        /// `checklist_templates.rule_scopes_legend`
        TRuleScopesLegend => "Scopes", "Périmètres";
        /// `checklist_templates.aria_remove_scope`
        TAriaRemoveScope => "Remove the scope {{scope}}", "Retirer le périmètre {{scope}}";
        /// `checklist_templates.rule_scope_other`
        TRuleScopeOther => "A plugin or an imported tool", "Un plugin ou un outil importé";
        /// `checklist_templates.rule_scope_other_placeholder`
        TRuleScopeOtherPlaceholder => "plugin:<id>, import:<source>/<tool> or import:*/<tool>", "plugin:<id>, import:<source>/<outil> ou import:*/<outil>";
        /// `checklist_templates.rule_scope_add_btn`
        TRuleScopeAddBtn => "Add", "Ajouter";
        /// `checklist_templates.rule_scope_hint`
        TRuleScopeHint => "A plugin by its id, an imported tool by its declared source's slug and the tool's name as the source declares it. The list suggests the plugins and the SARIF sources' tools that exist.", "Un plugin par son identifiant, un outil importé par l'identifiant de sa source déclarée et le nom de l'outil tel que la source le déclare. La liste suggère les plugins et les outils des sources SARIF qui existent.";
        /// `checklist_templates.rule_thresholds_legend`
        TRuleThresholdsLegend => "Thresholds per severity", "Seuils par sévérité";
        /// `checklist_templates.rule_thresholds_optional`
        TRuleThresholdsOptional => "Optional: what the open vulnerabilities may hold. A severity left blank is not judged.", "Facultatif : ce que les vulnérabilités ouvertes peuvent compter. Une sévérité laissée vide n'est pas jugée.";
        /// `checklist_templates.rule_thresholds_required`
        TRuleThresholdsRequired => "At least one severity: at most so many open, at least such a share resolved (settled triage left out of both), or both. A severity left blank is not judged.", "Au moins une sévérité : au plus tant d'ouverts, au moins telle part résolue (le triage réglé exclu des deux), ou les deux. Une sévérité laissée vide n'est pas jugée.";
        /// `checklist_templates.rule_col_severity`
        TRuleColSeverity => "Severity", "Sévérité";
        /// `checklist_templates.rule_col_max_open`
        TRuleColMaxOpen => "At most open", "Au plus ouverts";
        /// `checklist_templates.rule_col_min_resolved`
        TRuleColMinResolved => "At least resolved, 0 to 1", "Au moins résolus, de 0 à 1";
        /// `checklist_templates.aria_max_open`
        TAriaMaxOpen => "{{severity}}: at most open", "{{severity}} : au plus ouverts";
        /// `checklist_templates.aria_min_resolved`
        TAriaMinResolved => "{{severity}}: least share resolved, 0 to 1", "{{severity}} : part minimale résolue, de 0 à 1";
        /// `checklist_templates.rule_field_metric`
        TRuleFieldMetric => "Coverage counts", "La couverture compte";
        /// `checklist_templates.rule_field_minimum_ratio`
        TRuleFieldMinimumRatio => "Minimum coverage, above 0 and up to 1", "Couverture minimale, au-dessus de 0 et jusqu’à 1";
        /// `checklist_templates.rule_field_aggregation`
        TRuleFieldAggregation => "Judged", "Jugée";
        /// `checklist_templates.rule_field_pattern`
        TRuleFieldPattern => "Suites, as patterns", "Suites, sous forme de motifs";
        /// `checklist_templates.rule_field_minimum_tests`
        TRuleFieldMinimumTests => "Least number of tests run", "Nombre minimal de tests exécutés";
        /// `checklist_templates.rule_pattern_hint`
        TRulePatternHint => "The suite's whole name: * for any run of characters, ? for one — com.example.arch.*. Several patterns, separated by commas, must each be met on their own suites: *Test, *IT for unit and functional tests. Skipped tests do not count; a failed or errored one fails the line.", "Le nom complet de la suite : * pour une suite quelconque de caractères, ? pour un seul — com.example.arch.*. Plusieurs motifs, séparés par des virgules, doivent chacun être satisfaits par leurs propres suites : *Test, *IT pour les tests unitaires et fonctionnels. Les tests ignorés ne comptent pas ; un test en échec ou en erreur fait échouer la ligne.";
        /// `checklist_templates.rule_field_minimum_approvals`
        TRuleFieldMinimumApprovals => "Approvals by peers", "Approbations par des pairs";
        /// `checklist_templates.rule_field_window_days`
        TRuleFieldWindowDays => "Window (days)", "Fenêtre (jours)";
        /// `checklist_templates.rule_field_review_share`
        TRuleFieldReviewShare => "Share of merged changes (0 to 1)", "Part des changements fusionnés (0 à 1)";
        /// `checklist_templates.rule_field_branch`
        TRuleFieldBranch => "Branch", "Branche";
        /// `checklist_templates.rule_branch_placeholder`
        TRuleBranchPlaceholder => "default branch", "branche par défaut";
        /// `checklist_templates.rule_change_review_hint`
        TRuleChangeReviewHint => "Read hourly through the forge connection that imported or discovered each repository: the forge's settings where it offers them (GitLab Premium and Ultimate, GitHub), otherwise the merge requests or pull requests merged in the window and who approved them — an approval by the author never counts. The maximum age is how old that reading may be.", "Lu chaque heure par la connexion de forge qui a importé ou découvert chaque dépôt : les réglages de la forge quand elle en offre (GitLab Premium et Ultimate, GitHub), sinon les merge requests ou pull requests fusionnées dans la fenêtre et qui les a approuvées — une approbation par l'auteur ne compte jamais. L'âge maximal est l'âge que cette lecture peut avoir.";
        /// `checklist_templates.rule_coverage_scope_legend`
        TRuleCoverageScopeLegend => "Packages measured — optional", "Paquets mesurés — facultatif";
        /// `checklist_templates.rule_field_scope_include`
        TRuleFieldScopeInclude => "Only these, separated by commas", "Seulement ceux-ci, séparés par des virgules";
        /// `checklist_templates.rule_field_scope_exclude`
        TRuleFieldScopeExclude => "Except these, separated by commas", "Sauf ceux-ci, séparés par des virgules";
        /// `checklist_templates.rule_coverage_scope_hint`
        TRuleCoverageScopeHint => "Patterns over package paths, as the import keeps them: a JaCoCo or Cobertura package with its dots as slashes (org/example/service), an lcov file's directory. ** is any number of whole segments, * any characters within one; nothing else is a wildcard. Both blank measures the whole report. An import from before packages were kept has no data under a scope until the report is imported again.", "Des motifs sur les chemins des paquets, tels que l’import les conserve : un paquet JaCoCo ou Cobertura avec ses points lus comme des barres obliques (org/example/service), le répertoire d’un fichier lcov. ** vaut un nombre quelconque de segments entiers, * des caractères au sein d’un segment ; rien d’autre n’est un joker. Les deux vides mesurent tout le rapport. Un import antérieur à la conservation des paquets n’a pas de données sous un périmètre tant que le rapport n’est pas importé à nouveau.";
        /// `checklist_templates.rule_components_legend`
        TRuleComponentsLegend => "Packages required, at the versions allowed", "Paquets exigés, aux versions autorisées";
        /// `checklist_templates.aria_purl`
        TAriaPurl => "Package URL of package {{index}}", "URL du paquet {{index}}";
        /// `checklist_templates.rule_col_purl`
        TRuleColPurl => "pkg:type/namespace/name, without version", "pkg:type/espace/nom, sans version";
        /// `checklist_templates.aria_versions`
        TAriaVersions => "Allowed versions of package {{index}}", "Versions autorisées du paquet {{index}}";
        /// `checklist_templates.rule_col_versions`
        TRuleColVersions => "Allowed versions, separated by commas", "Versions autorisées, séparées par des virgules";
        /// `checklist_templates.aria_remove_component`
        TAriaRemoveComponent => "Remove package {{index}}", "Retirer le paquet {{index}}";
        /// `checklist_templates.rule_component_add_btn`
        TRuleComponentAddBtn => "Add a package", "Ajouter un paquet";
        /// `checklist_templates.rule_components_hint`
        TRuleComponentsHint => "A version is allowed when it is written here, as the SBOM states it — or, on a pkg:maven/ package, when it is in a Maven range written here: [1.17,2.0), [1.17.7], (,2.0), read in Maven's order (1.17-SNAPSHOT before 1.17, 5.3.0.RELEASE equal to 5.3.0). A version the SBOM does not state is not judged.", "Une version est autorisée lorsqu'elle est écrite ici, telle que le SBOM l'indique — ou, pour un paquet pkg:maven/, lorsqu'elle est dans une plage Maven écrite ici : [1.17,2.0), [1.17.7], (,2.0), lue dans l'ordre de Maven (1.17-SNAPSHOT avant 1.17, 5.3.0.RELEASE égale à 5.3.0). Une version que le SBOM n'indique pas n'est pas jugée.";
        /// `checklist_templates.rule_components_present_hint`
        TRuleComponentsPresentHint => "A package present whatever its version, including a version the SBOM does not state (managed by a BOM). A namespace — pkg:maven/org.example — asks for any of its packages, and the evidence lists each with its versions.", "Un paquet présent quelle que soit sa version, y compris une version que le SBOM n'indique pas (gérée par un BOM). Un espace de noms — pkg:maven/org.example — demande l'un quelconque de ses paquets, et la preuve liste chacun avec ses versions.";
        /// `checklist_templates.rule_keep_btn`
        TRuleKeepBtn => "Keep this rule", "Garder cette règle";
        /// `checklist_templates.rule_unbind_btn`
        TRuleUnbindBtn => "Measure by no rule", "Mesurer sans règle";
        /// `project_checklist.title`
        PTitle => "Security checklist", "Checklist de sécurité";
        /// `project_checklist.subtitle`
        PSubtitle => "The project's security checklist, answered line by line by the people who build it, then signed off by an approver.", "La checklist de sécurité du projet, remplie ligne par ligne par ceux qui le construisent, puis approuvée par un approbateur.";
        /// `project_checklist.back`
        PBack => "Solutions & projects", "Solutions et projets";
        /// `project_checklist.not_found`
        PNotFound => "This project does not exist or is not visible to you. A project's checklist is shown only to those who see the whole project.", "Ce projet n'existe pas ou ne vous est pas visible. La checklist d'un projet n'est montrée qu'à ceux qui voient le projet entier.";
        /// `project_checklist.error_load`
        PErrorLoad => "Could not load the checklist.", "Impossible de charger la checklist.";
        /// `project_checklist.error_write`
        PErrorWrite => "The change could not be saved.", "La modification n'a pas pu être enregistrée.";
        /// `project_checklist.error_download`
        PErrorDownload => "Could not download the file.", "Impossible de télécharger le fichier.";
        /// `project_checklist.error_history`
        PErrorHistory => "Could not load the line's history.", "Impossible de charger l'historique de la ligne.";
        /// `project_checklist.none`
        PNone => "This project has no security checklist yet.", "Ce projet n'a pas encore de checklist de sécurité.";
        /// `project_checklist.none_reader`
        PNoneReader => "This project has no security checklist yet. Somebody with write access opens one on a published template version.", "Ce projet n'a pas encore de checklist de sécurité. Une personne ayant un accès en écriture en ouvre une sur une version publiée d'un modèle.";
        /// `project_checklist.no_offered`
        PNoOffered => "No template version is published yet: a security lead publishes one under Checklist templates.", "Aucune version de modèle n'est encore publiée : un responsable sécurité en publie une dans Modèles de checklists.";
        /// `project_checklist.open_explain`
        POpenExplain => "Choose the published template version this project answers. Every line starts unanswered.", "Choisissez la version publiée du modèle à laquelle ce projet répond. Chaque ligne commence sans réponse.";
        /// `project_checklist.open_field`
        POpenField => "Template version", "Version du modèle";
        /// `project_checklist.open_btn`
        POpenBtn => "Open the checklist", "Ouvrir la checklist";
        /// `project_checklist.opened_notice`
        POpenedNotice => "The checklist is open: revision {{revision}}.", "La checklist est ouverte : révision {{revision}}.";
        /// `project_checklist.version_n`
        PVersionN => "version {{ordinal}}", "version {{ordinal}}";
        /// `project_checklist.version_unrenderable_suffix`
        PVersionUnrenderableSuffix => "cannot be signed off", "ne peut pas être approuvée";
        /// `project_checklist.version_unrenderable_cells`
        PVersionUnrenderableCells => "{{version}} cannot be chosen: no sign-off could fill its workbook in, since cells Vectispire writes into hold a formula other cells depend on — {{cells}}. It was published before Vectispire checked for this, and a published version never changes: ask whoever manages the checklist templates to publish a corrected version.", "{{version}} ne peut pas être choisie : aucune approbation ne pourrait remplir son classeur, car des cellules où Vectispire écrit portent une formule dont d'autres cellules dépendent — {{cells}}. Elle a été publiée avant que Vectispire ne le vérifie, et une version publiée ne change jamais : demandez à qui gère les modèles de checklist de publier une version corrigée.";
        /// `project_checklist.version_unrenderable_other`
        PVersionUnrenderableOther => "{{version}} cannot be chosen: no sign-off could fill its workbook in. {{detail}}", "{{version}} ne peut pas être choisie : aucune approbation ne pourrait remplir son classeur. {{detail}}";
        /// `project_checklist.revision_title`
        PRevisionTitle => "Revision {{revision}}", "Révision {{revision}}";
        /// `project_checklist.field_template`
        PFieldTemplate => "Template", "Modèle";
        /// `project_checklist.field_version`
        PFieldVersion => "Version", "Version";
        /// `project_checklist.field_status`
        PFieldStatus => "Status", "Statut";
        /// `project_checklist.field_author`
        PFieldAuthor => "Author", "Auteur";
        /// `project_checklist.field_opened`
        PFieldOpened => "Opened", "Ouverte";
        /// `project_checklist.field_submitted`
        PFieldSubmitted => "Submitted", "Soumise";
        /// `project_checklist.field_returned`
        PFieldReturned => "Returned", "Renvoyée";
        /// `project_checklist.field_signed_off`
        PFieldSignedOff => "Signed off", "Approuvée";
        /// `project_checklist.field_four_eyes`
        PFieldFourEyes => "Four-eyes", "Quatre yeux";
        /// `project_checklist.field_authors`
        PFieldAuthors => "Written by", "Écrite par";
        /// `project_checklist.by_at`
        PByAt => "{{who}}, {{at}}", "{{who}}, {{at}}";
        /// `project_checklist.moved_from`
        PMovedFrom => "opened from revision {{revision}}", "ouverte depuis la révision {{revision}}";
        /// `project_checklist.four_eyes_applied`
        PFourEyesApplied => "Applied: whoever signed it off wrote none of it.", "Appliqué : la personne qui l'a approuvée n'en a rien écrit.";
        /// `project_checklist.four_eyes_not_applied`
        PFourEyesNotApplied => "Not required when it was signed off.", "Non requis au moment de l'approbation.";
        /// `project_checklist.four_eyes_on`
        PFourEyesOn => "On: whoever signs it off must have written none of this revision.", "Actif : la personne qui l'approuve ne doit avoir rien écrit dans cette révision.";
        /// `project_checklist.four_eyes_off`
        PFourEyesOff => "Off: one of its authors may sign it off.", "Inactif : l'un de ses auteurs peut l'approuver.";
        /// `project_checklist.read_only_old`
        PReadOnlyOld => "An earlier revision, shown as it stands: it is never changed again.", "Une révision antérieure, montrée telle qu'elle est : elle n'est plus jamais modifiée.";
        /// `project_checklist.read_only_role`
        PReadOnlyRole => "You read this checklist; your role does not change it.", "Vous lisez cette checklist ; votre rôle ne la modifie pas.";
        /// `project_checklist.status_draft`
        PStatusDraft => "Draft", "Brouillon";
        /// `project_checklist.status_submitted`
        PStatusSubmitted => "Submitted", "Soumise";
        /// `project_checklist.status_signed_off`
        PStatusSignedOff => "Signed off", "Approuvée";
        /// `project_checklist.status_superseded`
        PStatusSuperseded => "Superseded", "Remplacée";
        /// `project_checklist.actions_title`
        PActionsTitle => "What can be done", "Ce qui peut être fait";
        /// `project_checklist.submit_btn`
        PSubmitBtn => "Submit for sign-off", "Soumettre pour approbation";
        /// `project_checklist.submit_blocked_one`
        PSubmitBlockedOne => "Not ready to submit: line {{lines}} still needs attention.", "Pas prête à être soumise : la ligne {{lines}} demande encore de l'attention.";
        /// `project_checklist.submit_blocked_other`
        PSubmitBlockedOther => "Not ready to submit: lines {{lines}} still need attention.", "Pas prête à être soumise : les lignes {{lines}} demandent encore de l'attention.";
        /// `project_checklist.submitted_notice`
        PSubmittedNotice => "Revision {{revision}} submitted for sign-off.", "Révision {{revision}} soumise pour approbation.";
        /// `project_checklist.sign_off_btn`
        PSignOffBtn => "Sign off", "Approuver";
        /// `project_checklist.sign_off_not_approver`
        PSignOffNotApprover => "Signing off is an approval: an administrator, a CISO or a security champion gives it.", "Approuver est une approbation : un administrateur, un RSSI ou un security champion la donne.";
        /// `project_checklist.sign_off_four_eyes`
        PSignOffFourEyes => "Four-eyes approval is on and you wrote part of this revision: a second person must sign it off.", "Le principe des quatre yeux est actif et vous avez écrit une partie de cette révision : une deuxième personne doit l'approuver.";
        /// `project_checklist.signed_notice`
        PSignedNotice => "Revision {{revision}} signed off.", "Révision {{revision}} approuvée.";
        /// `project_checklist.return_btn`
        PReturnBtn => "Return to its authors", "Renvoyer à ses auteurs";
        /// `project_checklist.field_return`
        PFieldReturn => "Why is it returned? Its authors read the reason.", "Pourquoi est-elle renvoyée ? Ses auteurs liront la raison.";
        /// `project_checklist.confirm_return_btn`
        PConfirmReturnBtn => "Return it", "La renvoyer";
        /// `project_checklist.problem_reason`
        PProblemReason => "Say why the checklist is returned: its authors read the reason.", "Dites pourquoi la checklist est renvoyée : ses auteurs liront la raison.";
        /// `project_checklist.returned_notice`
        PReturnedNotice => "Revision {{revision}} returned to its authors, a draft again.", "Révision {{revision}} renvoyée à ses auteurs, de nouveau en brouillon.";
        /// `project_checklist.reopen_btn`
        PReopenBtn => "Reopen as a new revision", "Rouvrir en nouvelle révision";
        /// `project_checklist.reopen_explain`
        PReopenExplain => "The signed revision stays exactly as it was signed. A new draft opens on the same version, every answer and proof carried as current.", "La révision approuvée reste exactement telle qu'elle a été approuvée. Un nouveau brouillon s'ouvre sur la même version, chaque réponse et chaque preuve reportées comme actuelles.";
        /// `project_checklist.reopened_notice`
        PReopenedNotice => "Revision {{revision}} opened from the signed-off revision.", "Révision {{revision}} ouverte depuis la révision approuvée.";
        /// `project_checklist.move_title`
        PMoveTitle => "Move to another version", "Passer à une autre version";
        /// `project_checklist.move_explain`
        PMoveExplain => "Opens a new revision on the version chosen. On the same template each answer is carried: as current where the line is unchanged, awaiting confirmation where it changed; a new line starts unanswered. Another template carries nothing. The revision it leaves stays readable.", "Ouvre une nouvelle révision sur la version choisie. Sur le même modèle, chaque réponse est reportée : comme actuelle là où la ligne n'a pas changé, en attente de confirmation là où elle a changé ; une ligne nouvelle commence sans réponse. Un autre modèle ne reporte rien. La révision quittée reste lisible.";
        /// `project_checklist.move_field`
        PMoveField => "Published version", "Version publiée";
        /// `project_checklist.move_btn`
        PMoveBtn => "Move the checklist", "Passer la checklist";
        /// `project_checklist.move_none`
        PMoveNone => "No other published version to move to.", "Aucune autre version publiée vers laquelle passer.";
        /// `project_checklist.moved_notice`
        PMovedNotice => "Revision {{revision}} opened on version {{ordinal}}.", "Révision {{revision}} ouverte sur la version {{ordinal}}.";
        FAwaiting => "To confirm", "À confirmer";
        PSubmitBlockedMany => "Not ready to submit: {{count}} lines still need attention.", "Pas prête à être soumise : {{count}} lignes demandent encore de l'attention.";
        PShowThoseOnly => "Show them only", "Les afficher seules";
        /// `project_checklist.filter_profiles`
        PFilterProfiles => "Asked of", "Demandé à";
        /// `project_checklist.filter_profiles_all`
        PFilterProfilesAll => "Every profile while none is ticked.", "Tous les profils tant qu'aucun n'est coché.";
        /// `project_checklist.filter_mine`
        PFilterMine => "My lines", "Mes lignes";
        /// `project_checklist.filter_count`
        PFilterCount => "{{shown}} of {{total}} lines shown", "{{shown}} lignes sur {{total}} affichées";
        /// `project_checklist.filter_clear`
        PFilterClear => "Show every line", "Afficher toutes les lignes";
        /// `project_checklist.filter_none`
        PFilterNone => "No line matches this filter.", "Aucune ligne ne correspond à ce filtre.";
        /// `project_checklist.no_domain`
        PNoDomain => "No domain", "Sans domaine";
        /// (new) The shortcut to the lines still to fill in, and a row's word for one.
        PChipToFill => "To fill", "À remplir";
        /// (new) The shortcut to the lines kept back for a proof.
        PChipProof => "Awaiting proof", "En attente de preuve";
        /// (new) The shortcut to the lines whose answer the measurement contradicts.
        PChipContradicted => "Measurement contradicted", "Mesure contredite";
        /// (new) The shortcut to every line.
        PChipAll => "All", "Toutes";
        /// (new) The shortcuts' group, for a screen reader.
        PChipsLabel => "Show the lines", "Afficher les lignes";
        /// (new) The chapters' list, for a screen reader.
        PChaptersLabel => "Chapters", "Chapitres";
        /// (new) The rows of the chapter shown, for a screen reader.
        PRowsLabel => "Lines of {{chapter}}", "Lignes de {{chapter}}";
        /// (new) Where the line shown sits in its chapter.
        PLineOf => "{{chapter}} · line {{n}} of {{total}}", "{{chapter}} · ligne {{n}} sur {{total}}";
        /// (new) The keys that move between lines.
        PKeysHint => "J / K to move between lines", "J / K pour passer d'une ligne à l'autre";
        /// (new) The header's button to the next line still to fill in.
        PNextToFillBtn => "Next to fill →", "Suivante à remplir →";
        /// (new) Said instead of that button once every line has its answer.
        PNothingToFill => "Every line has its answer", "Toutes les lignes ont leur réponse";
        /// (new) The header's progress.
        PProgressAnswered => "{{done}} / {{total}} answered", "{{done}} / {{total}} répondues";
        /// (new) The menu of the rarer acts: submit, move, documents.
        PMoreActions => "Other actions", "Autres actions";
        /// (new) A chosen profile narrows the lines further.
        PFilterProfilesMore => "Asked of a profile", "Demandé à un profil";
        /// `project_checklist.no_objective`
        PNoObjective => "No objective", "Sans objectif";
        /// `project_checklist.line_position`
        PLinePosition => "Line {{position}}", "Ligne {{position}}";
        /// `project_checklist.label_contact`
        PLabelContact => "Contact:", "Contact :";
        /// The KPI as a reader meets it on a line's card: what the answer is judged on.
        PLabelJudgedOn => "Judged on:", "Jugé sur :";
        /// A profile the line is asked of, on its card.
        PAskedOf => "Asked of {{who}}", "Demandé à {{who}}";
        /// An unanswered line answered from its card.
        PAriaAnswerNow => "Answer {{answer}} on line {{position}}", "Répondre {{answer}} à la ligne {{position}}";
        /// The last accepted write was on this line.
        PSavedTag => "Saved", "Enregistré";
        /// A chapter's bar, read aloud.
        PAriaChapterProgress => "{{done}} of {{total}} lines answered", "{{done}} lignes sur {{total}} ont leur réponse";
        /// `project_checklist.label_answer`
        PLabelAnswer => "Answer:", "Réponse :";
        /// `project_checklist.label_comment`
        PLabelComment => "Comment:", "Commentaire :";
        /// `project_checklist.label_evidence`
        PLabelEvidence => "Evidence:", "Preuves :";
        /// `project_checklist.validity`
        PValidity => "a proof holds {{months}} months", "une preuve vaut {{months}} mois";
        /// `project_checklist.ready_tag`
        PReadyTag => "Ready", "Prête";
        /// `project_checklist.unanswered_value`
        PUnansweredValue => "not answered", "sans réponse";
        /// `project_checklist.answer_yes`
        PAnswerYes => "Yes", "Oui";
        /// `project_checklist.answer_no`
        PAnswerNo => "No", "Non";
        /// `project_checklist.answer_not_applicable`
        PAnswerNotApplicable => "Not applicable", "Non applicable";
        /// `project_checklist.answered_by`
        PAnsweredBy => "answered by {{who}}, {{at}}", "répondu par {{who}}, {{at}}";
        /// `project_checklist.automatic_tag`
        PAutomaticTag => "Automatic — measured by Vectispire", "Automatique — mesuré par Vectispire";
        /// `project_checklist.automatic_tag_lapsed`
        PAutomaticTagLapsed => "Automatic — measured by Vectispire on {{at}}, no data since", "Automatique — mesuré par Vectispire le {{at}}, sans données depuis";
        /// `project_checklist.system_author`
        PSystemAuthor => "Vectispire", "Vectispire";
        /// `project_checklist.automatic_count_one`
        PAutomaticCountOne => "{{count}} automatic answer", "{{count}} réponse automatique";
        /// `project_checklist.automatic_count_other`
        PAutomaticCountOther => "{{count}} automatic answers", "{{count}} réponses automatiques";
        /// `project_checklist.takeover_hint`
        PTakeoverHint => "Answering replaces the automatic answer: the line becomes yours.", "Répondre remplace la réponse automatique : la ligne devient la vôtre.";
        /// `project_checklist.history_automatic`
        PHistoryAutomatic => "automatic", "automatique";
        /// `project_checklist.history_withdrawn`
        PHistoryWithdrawn => "Automatic answer withdrawn (no more data)", "Réponse automatique retirée (plus de données)";
        /// `project_checklist.carried_by`
        PCarriedBy => "carried by {{who}}, {{at}}", "reportée par {{who}}, {{at}}";
        /// `project_checklist.problem_unanswered`
        PProblemUnanswered => "Not answered yet", "Pas encore de réponse";
        /// `project_checklist.problem_awaiting_confirmation`
        PProblemAwaitingConfirmation => "Awaiting confirmation", "En attente de confirmation";
        /// `project_checklist.problem_comment_required`
        PProblemCommentRequired => "Comment required", "Commentaire requis";
        /// `project_checklist.problem_evidence_required`
        PProblemEvidenceRequired => "Evidence required", "Preuve requise";
        /// `project_checklist.problem_evidence_expired`
        PProblemEvidenceExpired => "Evidence out of date", "Preuve périmée";
        /// `project_checklist.evidence_kind_none`
        PEvidenceKindNone => "No evidence asked", "Aucune preuve demandée";
        /// `project_checklist.evidence_kind_link_or_file`
        PEvidenceKindLinkOrFile => "A yes needs a link or a file as evidence", "Un oui demande un lien ou un fichier comme preuve";
        /// `project_checklist.evidence_kind_file`
        PEvidenceKindFile => "A yes needs a file as evidence", "Un oui demande un fichier comme preuve";
        /// `project_checklist.awaiting_tag`
        PAwaitingTag => "Carried, awaiting confirmation", "Reportée, en attente de confirmation";
        /// `project_checklist.awaiting_explain`
        PAwaitingExplain => "This line changed since the answer was given. Answer it again, or confirm that the answer still holds.", "Cette ligne a changé depuis que la réponse a été donnée. Répondez-y de nouveau, ou confirmez que la réponse tient toujours.";
        /// `project_checklist.confirm_btn`
        PConfirmBtn => "Confirm the answer", "Confirmer la réponse";
        /// `project_checklist.aria_confirm`
        PAriaConfirm => "Confirm the answer to line {{position}}", "Confirmer la réponse à la ligne {{position}}";
        /// `project_checklist.change_answer_btn`
        PChangeAnswerBtn => "Change the answer", "Changer la réponse";
        /// `project_checklist.aria_answer`
        PAriaAnswer => "Answer line {{position}}", "Répondre à la ligne {{position}}";
        /// `project_checklist.save_answer_btn`
        PSaveAnswerBtn => "Save the answer", "Enregistrer la réponse";
        /// `project_checklist.comment_hint`
        PCommentHint => "Required for no and not applicable: whoever reads the checklist needs the reason.", "Requis pour non et non applicable : qui lit la checklist a besoin de la raison.";
        /// `project_checklist.problem_choose`
        PProblemChoose => "Choose an answer.", "Choisissez une réponse.";
        /// `project_checklist.problem_comment`
        PProblemComment => "A no or not applicable answer needs a comment saying why.", "Une réponse non ou non applicable demande un commentaire qui dit pourquoi.";
        /// `project_checklist.evidence_none`
        PEvidenceNone => "none attached.", "aucune jointe.";
        /// `project_checklist.evidence_performed`
        PEvidencePerformed => "performed on {{day}}", "réalisé le {{day}}";
        /// `project_checklist.evidence_valid_until`
        PEvidenceValidUntil => "valid until {{day}}", "valable jusqu'au {{day}}";
        /// `project_checklist.evidence_added`
        PEvidenceAdded => "added by {{who}}, {{at}}", "ajoutée par {{who}}, {{at}}";
        /// `project_checklist.evidence_withdrawn`
        PEvidenceWithdrawn => "withdrawn by {{who}}, {{at}}", "retirée par {{who}}, {{at}}";
        /// `project_checklist.evidence_carried`
        PEvidenceCarried => "Carried", "Reportée";
        /// `project_checklist.evidence_out_of_date`
        PEvidenceOutOfDate => "Out of date", "Périmée";
        /// `project_checklist.aria_download`
        PAriaDownload => "Download {{name}}", "Télécharger {{name}}";
        /// `project_checklist.withdraw_btn`
        PWithdrawBtn => "Withdraw", "Retirer";
        /// `project_checklist.aria_withdraw`
        PAriaWithdraw => "Withdraw the evidence {{name}}", "Retirer la preuve {{name}}";
        /// `project_checklist.add_evidence_btn`
        PAddEvidenceBtn => "Add evidence", "Ajouter une preuve";
        /// `project_checklist.aria_add_evidence`
        PAriaAddEvidence => "Add evidence to line {{position}}", "Ajouter une preuve à la ligne {{position}}";
        /// `project_checklist.evidence_link`
        PEvidenceLink => "A link", "Un lien";
        /// `project_checklist.evidence_file`
        PEvidenceFile => "A file", "Un fichier";
        /// `project_checklist.field_link`
        PFieldLink => "Link (https: or http:)", "Lien (https: ou http:)";
        /// `project_checklist.field_file`
        PFieldFile => "File, 25 MB at most — downloaded, never opened in the page", "Fichier, 25 Mo au plus — téléchargé, jamais ouvert dans la page";
        /// `project_checklist.field_performed_on`
        PFieldPerformedOn => "Day the work was done", "Jour où le travail a été fait";
        /// `project_checklist.save_evidence_btn`
        PSaveEvidenceBtn => "Attach", "Joindre";
        /// `project_checklist.too_large`
        PTooLarge => "The request body is larger than the {{limit}} bytes this route accepts.", "Le corps de la requête dépasse les {{limit}} octets que cette route accepte.";
        /// `project_checklist.problem_link`
        PProblemLink => "A link proof is an https: or http: address.", "Une preuve par lien est une adresse https: ou http:.";
        /// `project_checklist.problem_file`
        PProblemFile => "Choose a file.", "Choisissez un fichier.";
        /// `project_checklist.problem_day`
        PProblemDay => "State the day the work was done: a day, and not in the future.", "Indiquez le jour où le travail a été fait : un jour, et pas dans le futur.";
        /// `project_checklist.file_asked_hint`
        PFileAskedHint => "This line asks for a file: a link does not count as its evidence.", "Cette ligne demande un fichier : un lien ne compte pas comme sa preuve.";
        /// `project_checklist.history_btn`
        PHistoryBtn => "History", "Historique";
        /// `project_checklist.hide_history_btn`
        PHideHistoryBtn => "Hide the history", "Masquer l'historique";
        /// `project_checklist.aria_history`
        PAriaHistory => "History of line {{position}}", "Historique de la ligne {{position}}";
        /// `project_checklist.history_answers`
        PHistoryAnswers => "Answers, oldest first", "Réponses, de la plus ancienne à la plus récente";
        /// `project_checklist.history_evidence`
        PHistoryEvidence => "Evidence, withdrawn included", "Preuves, retirées comprises";
        /// `project_checklist.history_empty`
        PHistoryEmpty => "Nothing written on this line in this revision.", "Rien n'a été écrit sur cette ligne dans cette révision.";
        /// `project_checklist.history_confirmation`
        PHistoryConfirmation => "confirms the carried answer", "confirme la réponse reportée";
        /// `project_checklist.conflict_changed`
        PConflictChanged => "The checklist changed since you read it. Reload it, look at what changed, then try again.", "La checklist a changé depuis que vous l'avez lue. Rechargez-la, regardez ce qui a changé, puis réessayez.";
        /// `project_checklist.conflict_line_changed`
        PConflictLineChanged => "Somebody else wrote on this line since you read it. Reload the checklist to see their answer or evidence.", "Quelqu'un d'autre a écrit sur cette ligne depuis que vous l'avez lue. Rechargez la checklist pour voir sa réponse ou sa preuve.";
        /// `project_checklist.conflict_not_draft`
        PConflictNotDraft => "This revision is no longer a draft: it was submitted, signed off or set aside meanwhile. Reload it.", "Cette révision n'est plus un brouillon : elle a été soumise, approuvée ou mise de côté entre-temps. Rechargez-la.";
        /// `project_checklist.conflict_not_submitted`
        PConflictNotSubmitted => "This revision is no longer waiting for a sign-off. Reload it.", "Cette révision n'attend plus d'approbation. Rechargez-la.";
        /// `project_checklist.conflict_not_signed_off`
        PConflictNotSignedOff => "Only a signed-off revision is reopened. Reload the checklist.", "Seule une révision approuvée se rouvre. Rechargez la checklist.";
        /// `project_checklist.conflict_not_latest`
        PConflictNotLatest => "A newer revision of this checklist exists: act on that one. Reload the checklist.", "Une révision plus récente de cette checklist existe : agissez sur celle-là. Rechargez la checklist.";
        /// `project_checklist.conflict_incomplete_one`
        PConflictIncompleteOne => "Not every line is ready: line {{lines}} still needs attention.", "Toutes les lignes ne sont pas prêtes : la ligne {{lines}} demande encore de l'attention.";
        /// `project_checklist.conflict_incomplete_other`
        PConflictIncompleteOther => "Not every line is ready: lines {{lines}} still need attention.", "Toutes les lignes ne sont pas prêtes : les lignes {{lines}} demandent encore de l'attention.";
        /// `project_checklist.conflict_incomplete_reload`
        PConflictIncompleteReload => "Not every line is ready any more. Reload the checklist to see which.", "Toutes les lignes ne sont plus prêtes. Rechargez la checklist pour voir lesquelles.";
        /// `project_checklist.incomplete_line`
        PIncompleteLine => "Refused for this line:", "Refusé pour cette ligne :";
        /// `project_checklist.conflict_four_eyes`
        PConflictFourEyes => "Four-eyes approval: you wrote part of this revision, so a second person must sign it off. Written by: {{authors}}.", "Principe des quatre yeux : vous avez écrit une partie de cette révision, une deuxième personne doit donc l'approuver. Écrite par : {{authors}}.";
        /// `project_checklist.conflict_version_not_published`
        PConflictVersionNotPublished => "That version is no longer published. Reload to see the versions offered.", "Cette version n'est plus publiée. Rechargez pour voir les versions proposées.";
        /// `project_checklist.conflict_same_version`
        PConflictSameVersion => "The checklist is already on that version. After a sign-off, reopen the signed revision to start again on it.", "La checklist est déjà sur cette version. Après une approbation, rouvrez la révision approuvée pour recommencer dessus.";
        /// `project_checklist.conflict_version_unrenderable`
        PConflictVersionUnrenderable => "No sign-off could fill in the workbook of the version you chose, so nothing was opened or moved: cells Vectispire writes into hold a formula other cells depend on — {{cells}}. The version was published before Vectispire checked for this, and a published version never changes. Ask whoever manages the checklist templates to publish a corrected version, then open or move the checklist onto that one; a checklist already on this version can still be moved away from it.", "Aucune approbation ne pourrait remplir le classeur de la version choisie : rien n'a été ouvert ni changé de version. Des cellules où Vectispire écrit portent une formule dont d'autres cellules dépendent — {{cells}}. La version a été publiée avant que Vectispire ne le vérifie, et une version publiée ne change jamais. Demandez à qui gère les modèles de checklist de publier une version corrigée, puis ouvrez la checklist sur celle-ci ou passez-y ; une checklist déjà sur cette version peut toujours la quitter pour une autre.";
        /// `project_checklist.conflict_nothing_to_confirm`
        PConflictNothingToConfirm => "This line no longer has a carried answer awaiting confirmation. Reload the checklist.", "Cette ligne n'a plus de réponse reportée en attente de confirmation. Rechargez la checklist.";
        /// `project_checklist.conflict_evidence_withdrawn`
        PConflictEvidenceWithdrawn => "That evidence was already withdrawn. Reload the checklist.", "Cette preuve a déjà été retirée. Rechargez la checklist.";
        /// `project_checklist.reload_btn`
        PReloadBtn => "Reload the checklist", "Recharger la checklist";
        /// `project_checklist.revisions_title`
        PRevisionsTitle => "Revisions", "Révisions";
        /// `project_checklist.col_revision`
        PColRevision => "Revision", "Révision";
        /// `project_checklist.show_revision_btn`
        PShowRevisionBtn => "Read", "Lire";
        /// `project_checklist.aria_show_revision`
        PAriaShowRevision => "Read revision {{revision}}", "Lire la révision {{revision}}";
        /// `project_checklist.shown_tag`
        PShownTag => "Shown", "Affichée";
        /// `project_checklist.document_title`
        PDocumentTitle => "Document", "Document";
        /// `project_checklist.document_signed_btn`
        PDocumentSignedBtn => "Download the signed package", "Télécharger le paquet signé";
        /// `project_checklist.document_unsigned_btn`
        PDocumentUnsignedBtn => "Download an unsigned rendering", "Télécharger un rendu non signé";
        /// `project_checklist.document_signed_hint`
        PDocumentSignedHint => "A zip of your template's workbook filled in and checklist.json, with their signatures: produced and signed at the sign-off, the same bytes at every download.", "Un zip du classeur de votre modèle rempli et de checklist.json, avec leurs signatures : produit et signé à l'approbation, les mêmes octets à chaque téléchargement.";
        /// `project_checklist.document_unsigned_hint`
        PDocumentUnsignedHint => "A zip of your template's workbook filled in and checklist.json, rendered now and not signed: its Evidence sheet opens with “Draft — not signed off”.", "Un zip du classeur de votre modèle rempli et de checklist.json, rendu maintenant et sans signature : sa feuille Evidence s'ouvre par « Draft — not signed off ».";
        /// `project_checklist.verify_intro`
        PVerifyIntro => "Check each signature against the platform's public key, obtained separately from the document —", "Vérifiez chaque signature avec la clé publique de la plateforme, obtenue séparément du document —";
        /// `project_checklist.verify_key_link`
        PVerifyKeyLink => "download the public key (vectispire-signing-key.pub)", "télécharger la clé publique (vectispire-signing-key.pub)";
        /// `project_checklist.verify_copy`
        PVerifyCopy => "Copy the verification commands", "Copier les commandes de vérification";
        /// `project_checklist.verify_copied`
        PVerifyCopied => "Verification commands copied", "Commandes de vérification copiées";
        /// `project_checklist.verify_tlog`
        PVerifyTlog => "--insecure-ignore-tlog=true only says the signature was never published to Sigstore's public transparency log: Vectispire signs with its own key and publishes nothing. Without it cosign looks for an entry that does not exist. The key is what is checked.", "--insecure-ignore-tlog=true dit seulement que la signature n'a jamais été publiée dans le journal de transparence public de Sigstore : Vectispire signe avec sa propre clé et ne publie rien. Sans lui, cosign cherche une entrée qui n'existe pas. C'est la clé qui est vérifiée.";
        /// `project_checklist.aria_document_signed`
        PAriaDocumentSigned => "Download the signed package of revision {{revision}}", "Télécharger le paquet signé de la révision {{revision}}";
        /// `project_checklist.aria_document_unsigned`
        PAriaDocumentUnsigned => "Download an unsigned rendering of revision {{revision}}", "Télécharger un rendu non signé de la révision {{revision}}";
        /// `project_checklist.document_not_found`
        PDocumentNotFound => "The document of revision {{revision}} was not found: the project is no longer visible to you as a whole, or the revision does not exist. Reload the checklist.", "Le document de la révision {{revision}} est introuvable : le projet ne vous est plus visible en entier, ou la révision n'existe pas. Rechargez la checklist.";
        /// `project_checklist.error_document`
        PErrorDocument => "Could not download the document.", "Impossible de télécharger le document.";
        /// `project_checklist.conflict_measurement_contradicted_one`
        PConflictMeasurementContradictedOne => "Line {{lines}} is answered yes where the measurement is not met, and the submission is refused. Answer it as measured, or settle the findings through triage: a false positive leaves the figures once it is settled.", "La ligne {{lines}} répond oui là où la mesure n’est pas atteinte, et la soumission est refusée. Répondez-y comme mesuré, ou réglez les constats par le triage : un faux positif sort des chiffres une fois réglé.";
        /// `project_checklist.conflict_measurement_contradicted_other`
        PConflictMeasurementContradictedOther => "Lines {{lines}} are answered yes where the measurement is not met, and the submission is refused. Answer them as measured, or settle the findings through triage: a false positive leaves the figures once it is settled.", "Les lignes {{lines}} répondent oui là où la mesure n’est pas atteinte, et la soumission est refusée. Répondez-y comme mesuré, ou réglez les constats par le triage : un faux positif sort des chiffres une fois réglé.";
        /// `project_checklist.conflict_measurement_changed_one`
        PConflictMeasurementChangedOne => "A measurement changed since the submission — line {{lines}}. A sign-off would attest to evidence that is no longer what was submitted: return the revision to its authors.", "Une mesure a changé depuis la soumission — ligne {{lines}}. Une validation attesterait de preuves qui ne sont plus celles soumises : renvoyez la révision à ses auteurs.";
        /// `project_checklist.conflict_measurement_changed_other`
        PConflictMeasurementChangedOther => "Measurements changed since the submission — lines {{lines}}. A sign-off would attest to evidence that is no longer what was submitted: return the revision to its authors.", "Des mesures ont changé depuis la soumission — lignes {{lines}}. Une validation attesterait de preuves qui ne sont plus celles soumises : renvoyez la révision à ses auteurs.";
        /// `project_checklist.conflict_measurement_changed_answer`
        PConflictMeasurementChangedAnswer => "The measurement changed since you read it: it is read again here. Check what it says now, then answer.", "La mesure a changé depuis que vous l’avez lue : elle est relue ici. Vérifiez ce qu’elle dit maintenant, puis répondez.";
        /// `project_checklist.error_measurements`
        PErrorMeasurements => "Could not read the measurements.", "Impossible de lire les mesures.";
        /// `project_checklist.sign_off_blocked_measured_one`
        PSignOffBlockedMeasuredOne => "Line {{lines}} is measured otherwise than at the submission: the sign-off would be refused. Return the revision to its authors.", "La ligne {{lines}} est mesurée autrement qu’à la soumission : la validation serait refusée. Renvoyez la révision à ses auteurs.";
        /// `project_checklist.sign_off_blocked_measured_other`
        PSignOffBlockedMeasuredOther => "Lines {{lines}} are measured otherwise than at the submission: the sign-off would be refused. Return the revision to its authors.", "Les lignes {{lines}} sont mesurées autrement qu’à la soumission : la validation serait refusée. Renvoyez la révision à ses auteurs.";
        /// `project_checklist.measurements_live`
        PMeasurementsLive => "Measurements computed now ({{at}}) from the evidence recorded: live, never stored by reading them, and computed again at the submission and at the sign-off.", "Mesures calculées maintenant ({{at}}) à partir des preuves enregistrées : en direct, jamais conservées par leur lecture, et calculées à nouveau à la soumission et à la validation.";
        /// `project_checklist.measurements_frozen`
        PMeasurementsFrozen => "Measurements frozen by the sign-off: the evidence as it was judged then, not recomputed over data that has moved since.", "Mesures figées par la validation : les preuves telles qu’elles ont été jugées alors, non recalculées sur des données qui ont bougé depuis.";
        /// `project_checklist.measurements_stored`
        PMeasurementsStored => "The measurements last stored for this revision, not recomputed.", "Les dernières mesures conservées pour cette révision, non recalculées.";
        /// `project_checklist.measurements_loading`
        PMeasurementsLoading => "Reading the measurements…", "Lecture des mesures…";
        /// `project_checklist.measured_conflict_tag`
        PMeasuredConflictTag => "Refused by its measurement", "Refusée par sa mesure";
        /// `project_checklist.measured_conflict_line`
        PMeasuredConflictLine => "Answered {{answer}}, measured {{outcome}}", "Répondu {{answer}}, mesuré {{outcome}}";
        /// `project_checklist.measured_conflict_was`
        PMeasuredConflictWas => "{{outcome}} at the submission", "{{outcome}} à la soumission";
        /// `project_checklist.answer_resting`
        PAnswerResting => "This answer rests on the measurement read at {{at}}; the server applies the rule again and refuses it if the evidence moved.", "Cette réponse s’appuie sur la mesure lue le {{at}} ; le serveur applique la règle à nouveau et la refuse si les preuves ont bougé.";
        /// `project_checklist.answer_resting_dropped`
        PAnswerRestingDropped => "Another answer than the measured one rests on no measurement.", "Une autre réponse que celle mesurée ne s’appuie sur aucune mesure.";
        /// `project_checklist.label_measured_by`
        PLabelMeasuredBy => "Measured by", "Mesurée par";
        /// `project_checklist.outcome_pass`
        POutcomePass => "Met", "Atteint";
        /// `project_checklist.outcome_fail`
        POutcomeFail => "Not met", "Non atteint";
        /// `project_checklist.outcome_no_data`
        POutcomeNoData => "No data", "Pas de données";
        /// `project_checklist.reason_no_repository`
        PReasonNoRepository => "The project has no repository: there is nothing to measure, and nothing passes by default.", "Le projet n’a aucun dépôt : il n’y a rien à mesurer, et rien ne réussit par défaut.";
        /// `project_checklist.reason_never_examined`
        PReasonNeverExamined => "A repository has never been examined for this: no scan or import in which the step looked. Not \"nothing found\" — nothing looked.", "Un dépôt n’a jamais été examiné pour cela : aucune analyse ni aucun import où l’étape a regardé. Pas « rien trouvé » — rien regardé.";
        /// `project_checklist.reason_forge_unlinked`
        PReasonForgeUnlinked => "A repository is linked to no forge project: no forge connection imported it, and no discovery listed a repository with its URL. Import it from a forge connection, or run a discovery that lists it.", "Un dépôt n'est lié à aucun projet de forge : aucune connexion de forge ne l'a importé, et aucune découverte n'a listé de dépôt à son URL. Importez-le depuis une connexion de forge, ou lancez une découverte qui le liste.";
        /// `project_checklist.reason_forge_integration_disabled`
        PReasonForgeIntegrationDisabled => "A repository's forge connection is suspended: the platform governor disabled that forge's integration. Nothing is read from it, and a reading taken before the switch is not judged — re-enabling the forge resumes the line.", "La connexion de forge d'un dépôt est suspendue : le gouverneur de la plateforme a désactivé l'intégration de cette forge. Rien n'y est lu, et une lecture prise avant la bascule n'est pas jugée — réactiver la forge reprend la ligne.";
        /// `project_checklist.reason_forge_unreadable`
        PReasonForgeUnreadable => "The forge would not say how a repository's changes are reviewed — the connection's token was refused the project, its merge requests or its pull requests. The evidence gives the forge's own answer.", "La forge n'a pas dit comment les changements d'un dépôt sont revus — le jeton de la connexion s'est vu refuser le projet, ses merge requests ou ses pull requests. Les preuves donnent la réponse de la forge.";
        /// `project_checklist.reason_step_absent`
        PReasonStepAbsent => "The step or plugin was absent in every scan within the maximum age: it did not look, which is not finding nothing.", "L’étape ou le plugin était absent de chaque analyse dans l’âge maximal : il n’a pas regardé, ce qui n’est pas ne rien trouver.";
        /// `project_checklist.reason_plugin_unsigned`
        PReasonPluginUnsigned => "The plugin was refused: its manifest declares no signer, a signer is required, and the governor waived nothing. Nobody started the tool — sign its image, or record the waiver.", "Le plugin a été refusé : son manifeste ne déclare aucun signataire, un signataire est exigé, et le gouverneur n’a accordé aucune dérogation. Personne n’a lancé l’outil — signez son image, ou enregistrez la dérogation.";
        /// `project_checklist.reason_plugin_signature_unverified`
        PReasonPluginSignatureUnverified => "The plugin was refused: the signer its manifest declares did not verify its image. Nobody started the tool.", "Le plugin a été refusé : le signataire que déclare son manifeste n’a pas vérifié son image. Personne n’a lancé l’outil.";
        /// `project_checklist.reason_plugin_registry_authentication_required`
        PReasonPluginRegistryAuthenticationRequired => "The plugin was refused: its image's registry would not let the signature be read — the executor holds no credentials for it, or the ones it holds were refused. Whether the image is signed is unknown; nobody started the tool.", "Le plugin a été refusé : le registre de son image n’a pas laissé lire la signature — l’exécuteur n’a pas d’identifiants pour lui, ou ceux qu’il a ont été refusés. On ignore si l’image est signée ; personne n’a lancé l’outil.";
        /// `project_checklist.reason_language_not_analysed`
        PReasonLanguageNotAnalysed => "The analysis produced on a tree it could not read: a source language of the repository is read by none of the SAST rules the scan ran with, or the plugin reads none of the tree’s languages. Nothing found, because nothing was read.", "L’analyse a produit sur un arbre qu’elle ne pouvait pas lire : un langage source du dépôt n’est lu par aucune des règles SAST de l’analyse, ou le plugin ne lit aucun des langages de l’arbre. Rien trouvé, parce que rien n’a été lu.";
        /// `project_checklist.reason_examination_unrecorded`
        PReasonExaminationUnrecorded => "The scans within the maximum age predate the record of which steps ran: whether it looked is unknown until the next scan.", "Les analyses dans l’âge maximal précèdent l’enregistrement des étapes exécutées : on ne sait pas si l’étape a regardé avant la prochaine analyse.";
        /// `project_checklist.reason_languages_unrecorded`
        PReasonLanguagesUnrecorded => "The scan did not record the languages of its tree, or those its analysis reads: whether it read the code is unknown until the next scan.", "L’analyse n’a pas enregistré les langages de son arbre, ou ceux que lit son examen : on ne sait pas si elle a lu le code avant la prochaine analyse.";
        /// `project_checklist.reason_inventory_absent`
        PReasonInventoryAbsent => "The newest analysis no longer holds its SBOM, and its inventory lists nothing: whether the packages are there, nothing recorded. Scan the repository again.", "La dernière analyse ne conserve plus son SBOM, et son inventaire ne liste rien : la présence des paquets n’a pas été enregistrée. Analysez à nouveau le dépôt.";
        /// `project_checklist.reason_version_unrecorded`
        PReasonVersionUnrecorded => "A declared package is in the SBOM, and the SBOM states no version for it — a Maven version inherited from a parent or a BOM the inventory did not resolve. Present, at a version nobody recorded: not judged.", "Un paquet déclaré figure dans le SBOM, et le SBOM n’en indique pas la version — une version Maven héritée d’un parent ou d’un BOM que l’inventaire n’a pas résolu. Présent, à une version que personne n’a enregistrée : non jugé.";
        /// `project_checklist.reason_packages_unrecorded`
        PReasonPackagesUnrecorded => "The rule measures a scope of packages, and the newest coverage import was accepted before imports kept their packages: only its totals are known. Import the report again to measure the scope.", "La règle mesure un périmètre de paquets, et le dernier import de couverture a été accepté avant que les imports ne conservent leurs paquets : seuls ses totaux sont connus. Importez à nouveau le rapport pour mesurer le périmètre.";
        /// `project_checklist.reason_packages_not_kept`
        PReasonPackagesNotKept => "The rule measures a scope of packages, and the newest coverage import did not keep them — too many packages, a path too long to store whole, or counts that did not add up to the totals. The evidence says which.", "La règle mesure un périmètre de paquets, et le dernier import de couverture ne les a pas conservés — trop de paquets, un chemin trop long pour être stocké entier, ou des comptes qui ne s’additionnent pas aux totaux. La preuve dit lequel.";
        /// `project_checklist.reason_scope_matches_nothing`
        PReasonScopeMatchesNothing => "None of the report's packages is in the rule's scope: nothing in it was counted, which is neither 0% nor 100%. Check the patterns against the report's paths.", "Aucun paquet du rapport n’entre dans le périmètre de la règle : rien n’y a été compté, ce qui n’est ni 0 % ni 100 %. Vérifiez les motifs au regard des chemins du rapport.";
        /// `project_checklist.reason_review_incomplete`
        PReasonReviewIncomplete => "The forge's reading does not cover the whole window: more changes were merged than one reading takes, or it covers fewer days than the rule asks. A part of the window is not the window.", "La lecture de la forge ne couvre pas toute la fenêtre : plus de changements ont été fusionnés qu'une lecture n'en prend, ou elle couvre moins de jours que la règle n'en demande. Une partie de la fenêtre n'est pas la fenêtre.";
        /// `project_checklist.reason_no_change_merged`
        PReasonNoChangeMerged => "No change was merged into the branch in the window: every one of none is not all.", "Aucun changement n'a été fusionné dans la branche pendant la fenêtre : chacun de zéro n'est pas tous.";
        /// `project_checklist.reason_stale`
        PReasonStale => "The newest evidence is older than the rule’s maximum age.", "La preuve la plus récente est plus ancienne que l’âge maximal de la règle.";
        /// `project_checklist.reason_not_applicable_anywhere`
        PReasonNotApplicableAnywhere => "The plugin applies to none of the project’s repositories: a line passed by a tool that looked at nothing would rest on absent data.", "Le plugin ne s’applique à aucun dépôt du projet : une ligne réussie par un outil qui n’a rien regardé reposerait sur des données absentes.";
        /// `project_checklist.reason_suite_not_found`
        PReasonSuiteNotFound => "No suite of the newest test report matches the rule’s pattern.", "Aucune suite du rapport de tests le plus récent ne correspond au motif de la règle.";
        /// `project_checklist.reason_no_test_ran`
        PReasonNoTestRan => "The matching suites ran no test; skipped tests do not count.", "Les suites correspondantes n’ont exécuté aucun test ; les tests ignorés ne comptent pas.";
        /// `project_checklist.reason_short_no_repository`
        PReasonShortNoRepository => "no repository", "aucun dépôt";
        /// `project_checklist.reason_short_never_examined`
        PReasonShortNeverExamined => "never examined", "jamais examiné";
        /// `project_checklist.reason_short_forge_integration_disabled`
        PReasonShortForgeIntegrationDisabled => "forge disabled", "forge désactivée";
        /// `project_checklist.reason_short_forge_unlinked`
        PReasonShortForgeUnlinked => "no forge project", "aucun projet de forge";
        /// `project_checklist.reason_short_forge_unreadable`
        PReasonShortForgeUnreadable => "forge refused", "refus de la forge";
        /// `project_checklist.reason_short_step_absent`
        PReasonShortStepAbsent => "step absent", "étape absente";
        /// `project_checklist.reason_short_plugin_unsigned`
        PReasonShortPluginUnsigned => "plugin unsigned", "plugin non signé";
        /// `project_checklist.reason_short_plugin_signature_unverified`
        PReasonShortPluginSignatureUnverified => "signature not verified", "signature non vérifiée";
        /// `project_checklist.reason_short_plugin_registry_authentication_required`
        PReasonShortPluginRegistryAuthenticationRequired => "registry authentication required", "authentification au registre requise";
        /// `project_checklist.reason_short_language_not_analysed`
        PReasonShortLanguageNotAnalysed => "language not analysed", "langage non analysé";
        /// `project_checklist.reason_short_examination_unrecorded`
        PReasonShortExaminationUnrecorded => "examination unrecorded", "examen non enregistré";
        /// `project_checklist.reason_short_languages_unrecorded`
        PReasonShortLanguagesUnrecorded => "languages unrecorded", "langages non enregistrés";
        /// `project_checklist.reason_short_version_unrecorded`
        PReasonShortVersionUnrecorded => "version unrecorded", "version non enregistrée";
        /// `project_checklist.reason_short_inventory_absent`
        PReasonShortInventoryAbsent => "no inventory kept", "aucun inventaire conservé";
        /// `project_checklist.reason_short_packages_unrecorded`
        PReasonShortPackagesUnrecorded => "re-import needed", "réimport nécessaire";
        /// `project_checklist.reason_short_packages_not_kept`
        PReasonShortPackagesNotKept => "packages not kept", "paquets non conservés";
        /// `project_checklist.reason_short_scope_matches_nothing`
        PReasonShortScopeMatchesNothing => "scope matches nothing", "périmètre vide";
        /// `project_checklist.reason_short_review_incomplete`
        PReasonShortReviewIncomplete => "window not covered", "fenêtre non couverte";
        /// `project_checklist.reason_short_no_change_merged`
        PReasonShortNoChangeMerged => "nothing merged", "rien de fusionné";
        /// `project_checklist.reason_short_stale`
        PReasonShortStale => "too old", "trop ancienne";
        /// `project_checklist.reason_short_not_applicable_anywhere`
        PReasonShortNotApplicableAnywhere => "applies nowhere", "ne s’applique nulle part";
        /// `project_checklist.reason_short_suite_not_found`
        PReasonShortSuiteNotFound => "no matching suite", "aucune suite correspondante";
        /// `project_checklist.reason_short_no_test_ran`
        PReasonShortNoTestRan => "no test ran", "aucun test exécuté";
        /// `project_checklist.look_examined`
        PLookExamined => "examined", "examiné";
        /// `project_checklist.look_not_applicable`
        PLookNotApplicable => "not applicable, left out", "non applicable, écarté";
        /// `project_checklist.source_scan`
        PSourceScan => "Scan {{id}}", "Analyse {{id}}";
        /// `project_checklist.source_sarif_import`
        PSourceSarifImport => "SARIF import {{id}}", "Import SARIF {{id}}";
        /// `project_checklist.source_coverage_import`
        PSourceCoverageImport => "Coverage report {{id}}", "Rapport de couverture {{id}}";
        /// `project_checklist.source_test_report_import`
        PSourceTestReportImport => "Test report {{id}}", "Rapport de tests {{id}}";
        /// `project_checklist.source_forge_review`
        PSourceForgeReview => "Forge reading {{id}}", "Lecture de la forge {{id}}";
        /// `project_checklist.reconciliation_consistent`
        PReconciliationConsistent => "Consistent", "Cohérent";
        /// `project_checklist.reconciliation_contradicted`
        PReconciliationContradicted => "Contradicted: yes where the measurement is not met", "Contredit : oui là où la mesure n’est pas atteinte";
        /// `project_checklist.reconciliation_declared_not_measured`
        PReconciliationDeclaredNotMeasured => "Declared, not measured", "Déclaré, non mesuré";
        /// `project_checklist.reconciliation_measured_before`
        PReconciliationMeasuredBefore => "Measured before, no data now", "Mesuré auparavant, sans données aujourd’hui";
        /// `project_checklist.reconciliation_understated`
        PReconciliationUnderstated => "Understated: no where the measurement is met", "Sous-déclaré : non là où la mesure est atteinte";
        /// `project_checklist.reconciliation_excluded`
        PReconciliationExcluded => "Argued out of scope", "Argumenté hors périmètre";
        /// `project_checklist.reconciliation_not_measured_here`
        PReconciliationNotMeasuredHere => "Not measured here", "Non mesuré ici";
        /// `project_checklist.reconciliation_unanswered`
        PReconciliationUnanswered => "Not answered yet", "Pas encore répondu";
        /// `project_checklist.measured_problem_contradicted`
        PMeasuredProblemContradicted => "A yes against a measurement not met is refused at the submission", "Un oui contre une mesure non atteinte est refusé à la soumission";
        /// `project_checklist.measured_problem_comment_required`
        PMeasuredProblemCommentRequired => "No data: a yes needs a comment", "Pas de données : un oui demande un commentaire";
        /// `project_checklist.measured_problem_evidence_required`
        PMeasuredProblemEvidenceRequired => "No data: a yes needs a proof", "Pas de données : un oui demande une preuve";
        /// `project_checklist.measured_problem_evidence_expired`
        PMeasuredProblemEvidenceExpired => "No data: the proof of this yes is out of date", "Pas de données : la preuve de ce oui est périmée";
        /// `project_checklist.measured_as_of`
        PMeasuredAsOf => "As of {{at}} — the oldest evidence it rests on", "Au {{at}} — la preuve la plus ancienne sur laquelle elle repose";
        /// `project_checklist.measured_as_of_none`
        PMeasuredAsOfNone => "It rests on no evidence.", "Elle ne repose sur aucune preuve.";
        /// `project_checklist.changed_since_submission`
        PChangedSinceSubmission => "Changed since the submission, which found: {{outcome}}", "Changée depuis la soumission, qui avait trouvé : {{outcome}}";
        /// `project_checklist.figures_caption`
        PFiguresCaption => "Figures of line {{position}}", "Chiffres de la ligne {{position}}";
        /// `project_checklist.col_scope`
        PColScope => "Scope", "Périmètre";
        /// `project_checklist.col_severity`
        PColSeverity => "Severity", "Sévérité";
        /// `project_checklist.col_open`
        PColOpen => "Open", "Ouverts";
        /// `project_checklist.col_resolved`
        PColResolved => "Resolved", "Résolus";
        /// `project_checklist.col_met`
        PColMet => "Met", "Atteint";
        /// `project_checklist.answer_measured_yes_btn`
        PAnswerMeasuredYesBtn => "Answer yes, as measured", "Répondre oui, comme mesuré";
        /// `project_checklist.answer_measured_no_btn`
        PAnswerMeasuredNoBtn => "Answer no, as measured", "Répondre non, comme mesuré";
        /// `project_checklist.aria_answer_measured`
        PAriaAnswerMeasured => "Answer line {{position}} as measured", "Répondre à la ligne {{position}} comme mesuré";
        /// `project_checklist.no_data_answer_hint`
        PNoDataAnswerHint => "No measurement to rest an answer on: answer it yourself. A yes where there is no data needs a comment and a proof.", "Aucune mesure sur laquelle appuyer une réponse : répondez vous-même. Un oui sans données demande un commentaire et une preuve.";
        /// `project_checklist.as_measured_btn`
        PAsMeasuredBtn => "Answer every measured line as measured", "Répondre comme mesuré pour les lignes mesurées";
        /// `project_checklist.as_measured_hint`
        PAsMeasuredHint => "Each unanswered line measured met is answered yes, resting on the measurement shown; a line not met waits for your no and its comment.", "Chaque ligne sans réponse mesurée atteinte reçoit un oui, appuyé sur la mesure affichée ; une ligne non atteinte attend votre non et son commentaire.";
        /// `project_checklist.as_measured_answered_one`
        PAsMeasuredAnsweredOne => "{{count}} line answered yes as measured.", "{{count}} ligne répondue oui, comme mesuré.";
        /// `project_checklist.as_measured_answered_other`
        PAsMeasuredAnsweredOther => "{{count}} lines answered yes as measured.", "{{count}} lignes répondues oui, comme mesuré.";
        /// `project_checklist.as_measured_needs_comment_one`
        PAsMeasuredNeedsCommentOne => "Line {{lines}}, measured as not met, needs your “no” with a comment:", "La ligne {{lines}}, mesurée non atteinte, attend votre « non » avec un commentaire :";
        /// `project_checklist.as_measured_needs_comment_other`
        PAsMeasuredNeedsCommentOther => "Lines {{lines}}, measured as not met, need your “no” with a comment:", "Les lignes {{lines}}, mesurées non atteintes, attendent votre « non » avec un commentaire :";
        /// `project_checklist.as_measured_answer_no`
        PAsMeasuredAnswerNo => "Line {{position}}: answer no", "Ligne {{position}} : répondre non";
        /// `project_checklist.as_measured_changed_one`
        PAsMeasuredChangedOne => "The measurement of line {{lines}} changed since you read it: check it again, then answer.", "La mesure de la ligne {{lines}} a changé depuis votre lecture : vérifiez-la à nouveau, puis répondez.";
        /// `project_checklist.as_measured_changed_other`
        PAsMeasuredChangedOther => "The measurement of lines {{lines}} changed since you read it: check it again, then answer.", "La mesure des lignes {{lines}} a changé depuis votre lecture : vérifiez-la à nouveau, puis répondez.";
        /// `project_checklist.as_measured_not_shown_one`
        PAsMeasuredNotShownOne => "Line {{lines}} is measured met now, which the page had not shown you: read it, then answer.", "La ligne {{lines}} est désormais mesurée atteinte, ce que la page ne vous avait pas montré : lisez-la, puis répondez.";
        /// `project_checklist.as_measured_not_shown_other`
        PAsMeasuredNotShownOther => "Lines {{lines}} are measured met now, which the page had not shown you: read them, then answer.", "Les lignes {{lines}} sont désormais mesurées atteintes, ce que la page ne vous avait pas montré : lisez-les, puis répondez.";
        /// `project_checklist.as_measured_no_data_one`
        PAsMeasuredNoDataOne => "Line {{lines}} has no data: answer it yourself — a yes there needs a comment and a proof.", "La ligne {{lines}} n’a pas de données : répondez vous-même — un oui y demande un commentaire et une preuve.";
        /// `project_checklist.as_measured_no_data_other`
        PAsMeasuredNoDataOther => "Lines {{lines}} have no data: answer them yourself — a yes there needs a comment and a proof.", "Les lignes {{lines}} n’ont pas de données : répondez vous-même — un oui y demande un commentaire et une preuve.";
        /// `project_checklist.as_measured_already_answered_one`
        PAsMeasuredAlreadyAnsweredOne => "Line {{lines}} was answered meanwhile: its answer is left as it is.", "La ligne {{lines}} a reçu une réponse entre-temps : elle est laissée telle quelle.";
        /// `project_checklist.as_measured_already_answered_other`
        PAsMeasuredAlreadyAnsweredOther => "Lines {{lines}} were answered meanwhile: their answer is left as it is.", "Les lignes {{lines}} ont reçu une réponse entre-temps : leurs réponses sont laissées telles quelles.";
        /// `project_checklist.as_measured_dismiss`
        PAsMeasuredDismiss => "Dismiss the summary", "Fermer le récapitulatif";
        /// `project_checklist.measured_evidence_show_btn`
        PMeasuredEvidenceShowBtn => "Show the evidence ({{count}})", "Afficher les preuves ({{count}})";
        /// `project_checklist.measured_evidence_hide_btn`
        PMeasuredEvidenceHideBtn => "Hide the evidence", "Masquer les preuves";
        /// `project_checklist.aria_measured_evidence`
        PAriaMeasuredEvidence => "Evidence measured for line {{position}}", "Preuves mesurées pour la ligne {{position}}";
        /// `project_checklist.col_repository`
        PColRepository => "Repository", "Dépôt";
        /// `project_checklist.col_status`
        PColStatus => "Status", "Statut";
        /// `project_checklist.col_source`
        PColSource => "Read", "Lu";
        /// `project_checklist.col_at`
        PColAt => "Date", "Date";
        /// `project_checklist.col_digest`
        PColDigest => "Digest", "Empreinte";
        /// `project_checklist.col_detail`
        PColDetail => "Detail", "Détail";
        /// `project_checklist.repository_n`
        PRepositoryN => "#{{id}}", "n° {{id}}";
        /// `project_checklist.measurement_none`
        PMeasurementNone => "No measurement was stored for this revision.", "Aucune mesure n’a été conservée pour cette révision.";
        /// `checklist_contacts.title`
        CTitle => "Contacts", "Contacts";
        /// `checklist_contacts.intro`
        CIntro => "Each profile of the template's contact column — PO, BA, Arch… — linked to the account that fills in its lines. Once a week, with reminders switched on, that account receives by e-mail its lines still unanswered or waiting for confirmation; a profile linked to nobody, or to an account that would not be reminded, is listed to the CISOs instead.", "Chaque profil de la colonne de contact du modèle — PO, BA, Arch… — lié au compte qui remplit ses lignes. Une fois par semaine, rappels activés, ce compte reçoit par e-mail ses lignes encore sans réponse ou en attente de confirmation ; un profil lié à personne, ou à un compte qui ne serait pas rappelé, est signalé aux CISO à la place.";
        /// `checklist_contacts.none`
        CNone => "The checklist's contact column names no profile.", "La colonne de contact de la checklist ne nomme aucun profil.";
        /// `checklist_contacts.profile`
        CProfile => "Profile", "Profil";
        /// `checklist_contacts.open_lines`
        COpenLines => "Lines to fill in", "Lignes à remplir";
        /// `checklist_contacts.account`
        CAccount => "Account", "Compte";
        /// `checklist_contacts.nobody`
        CNobody => "Nobody", "Personne";
        /// `checklist_contacts.account_n`
        CAccountN => "Account #{{id}}", "Compte n° {{id}}";
        /// `checklist_contacts.choose`
        CChoose => "Account linked to {{profile}}", "Compte lié à {{profile}}";
        /// `checklist_contacts.ciso_fallback`
        CCisoFallback => "Reminded to the CISOs", "Rappelé aux CISO";
        /// `checklist_contacts.warning_account_gone`
        CWarningAccountGone => "Account deleted", "Compte supprimé";
        /// `checklist_contacts.warning_account_inactive`
        CWarningAccountInactive => "Account deactivated", "Compte désactivé";
        /// `checklist_contacts.warning_no_email`
        CWarningNoEmail => "No e-mail address", "Pas d'adresse e-mail";
        /// `checklist_contacts.warning_cannot_fill`
        CWarningCannotFill => "Can no longer fill in this checklist", "Ne peut plus remplir cette checklist";
        /// `checklist_contacts.warning_not_reminded`
        CWarningNotReminded => "Not reminded", "Pas rappelé";
        /// `checklist_contacts.load_failed`
        CLoadFailed => "The contacts could not be read.", "Les contacts n'ont pas pu être lus.";
        /// `checklist_contacts.candidates_failed`
        CCandidatesFailed => "The accounts that may be linked could not be read.", "Les comptes pouvant être liés n'ont pas pu être lus.";
        /// `checklist_contacts.link_failed`
        CLinkFailed => "The contact could not be changed.", "Le contact n'a pas pu être modifié.";
        /// `checklist_rules.kind_dependency_analysis`
        RKindDependencyAnalysis => "Dependencies analysed", "Dépendances analysées";
        /// `checklist_rules.kind_findings_threshold`
        RKindFindingsThreshold => "Findings within thresholds", "Constats sous les seuils";
        /// `checklist_rules.kind_coverage_threshold`
        RKindCoverageThreshold => "Test coverage", "Couverture de tests";
        /// `checklist_rules.kind_test_suite_passed`
        RKindTestSuitePassed => "Test suite passed", "Suite de tests réussie";
        /// `checklist_rules.kind_component_versions`
        RKindComponentVersions => "Component versions allowed", "Versions de composants autorisées";
        /// `checklist_rules.kind_change_review`
        RKindChangeReview => "Changes reviewed by a peer", "Changements revus par un pair";
        /// `checklist_rules.kind_component_present`
        RKindComponentPresent => "Component present", "Composant présent";
        /// `checklist_rules.metric_line`
        RMetricLine => "lines", "lignes";
        /// `checklist_rules.metric_branch`
        RMetricBranch => "branches", "branches";
        /// `checklist_rules.aggregation_per_repository`
        RAggregationPerRepository => "on every repository", "sur chaque dépôt";
        /// `checklist_rules.aggregation_project_weighted`
        RAggregationProjectWeighted => "over the project, weighted by size", "sur le projet, pondérée par la taille";
        /// `checklist_rules.scope_all`
        RScopeAll => "All scopes", "Tous les périmètres";
        /// `checklist_rules.scope_plugin`
        RScopePlugin => "Plugin {{id}}", "Plugin {{id}}";
        /// `checklist_rules.scope_import`
        RScopeImport => "{{tool}}, imported through {{source}}", "{{tool}}, importé par {{source}}";
        /// `checklist_rules.summary_max_open_one`
        RSummaryMaxOpenOne => "at most {{count}} open", "au plus {{count}} ouvert";
        /// `checklist_rules.summary_max_open_other`
        RSummaryMaxOpenOther => "at most {{count}} open", "au plus {{count}} ouverts";
        /// `checklist_rules.summary_min_resolved`
        RSummaryMinResolved => "at least {{percent}} resolved", "au moins {{percent}} résolus";
        /// `checklist_rules.summary_schedule_required`
        RSummaryScheduleRequired => "Every repository's dependencies analysed by a scan that kept its SBOM, and the repository scheduled at least as often as the maximum age", "Les dépendances de chaque dépôt analysées par une analyse qui a conservé son SBOM, et le dépôt planifié au moins aussi souvent que l'âge maximal";
        /// `checklist_rules.summary_schedule_not_required`
        RSummaryScheduleNotRequired => "Every repository's dependencies analysed by a scan that kept its SBOM; the schedule is not checked", "Les dépendances de chaque dépôt analysées par une analyse qui a conservé son SBOM ; la planification n'est pas vérifiée";
        /// `checklist_rules.summary_scopes`
        RSummaryScopes => "Every scope looked on every repository: {{scopes}}", "Chaque périmètre a regardé chaque dépôt : {{scopes}}";
        /// `checklist_rules.summary_coverage`
        RSummaryCoverage => "Coverage of {{metric}} at least {{percent}}, {{aggregation}}", "Couverture des {{metric}} d'au moins {{percent}}, {{aggregation}}";
        /// `checklist_rules.summary_suite`
        RSummarySuite => "Suites matching {{pattern}} ran at least {{tests}} tests, none failed nor errored", "Les suites correspondant à {{pattern}} ont exécuté au moins {{tests}} tests, sans échec ni erreur";
        /// `checklist_rules.summary_suites`
        RSummarySuites => "Suites matching each of {{patterns}} ran at least {{tests}} tests, pattern by pattern, none failed nor errored", "Les suites correspondant à chacun des motifs {{patterns}} ont exécuté au moins {{tests}} tests, motif par motif, sans échec ni erreur";
        /// `checklist_rules.summary_component`
        RSummaryComponent => "{{prefix}} present, at one of: {{versions}}", "{{prefix}} présent, dans l'une des versions : {{versions}}";
        /// `checklist_rules.summary_change_review_one`
        RSummaryChangeReviewOne => "At least {{percent}} of the changes merged in the last {{days}} days approved by at least {{count}} person other than their author — or a forge configuration requiring it", "Au moins {{percent}} des changements fusionnés ces {{days}} derniers jours approuvés par au moins {{count}} personne autre que leur auteur — ou une configuration de la forge qui l'exige";
        /// `checklist_rules.summary_change_review_other`
        RSummaryChangeReviewOther => "At least {{percent}} of the changes merged in the last {{days}} days approved by at least {{count}} people other than their author — or a forge configuration requiring it", "Au moins {{percent}} des changements fusionnés ces {{days}} derniers jours approuvés par au moins {{count}} personnes autres que leur auteur — ou une configuration de la forge qui l'exige";
        /// `checklist_rules.summary_branch`
        RSummaryBranch => "Changes merged into {{branch}}", "Changements fusionnés dans {{branch}}";
        /// `checklist_rules.summary_default_branch`
        RSummaryDefaultBranch => "Changes merged into the default branch the forge names", "Changements fusionnés dans la branche par défaut que nomme la forge";
        /// `checklist_rules.summary_component_present`
        RSummaryComponentPresent => "{{prefix}} present, whatever its version", "{{prefix}} présent, quelle que soit sa version";
        /// `checklist_rules.summary_age`
        RSummaryAge => "Evidence at most {{days}} days old", "Preuves d'au plus {{days}} jours";
        /// `checklist_rules.problem_max_age`
        RProblemMaxAge => "State the maximum age of the evidence: a whole number of days, {{min}} to {{max}}.", "Indiquez l'âge maximal des preuves : un nombre entier de jours, de {{min}} à {{max}}.";
        /// `checklist_rules.problem_require_schedule`
        RProblemRequireSchedule => "Say whether the repository's schedule must run at least as often as the maximum age.", "Indiquez si la planification du dépôt doit s'exécuter au moins aussi souvent que l'âge maximal.";
        /// `checklist_rules.problem_scopes_count`
        RProblemScopesCount => "Name 1 to {{max}} scopes.", "Nommez de 1 à {{max}} périmètres.";
        /// `checklist_rules.problem_scope_invalid`
        RProblemScopeInvalid => "\"{{scope}}\" is no scope: builtin:<step>, plugin:<id> or import:<source>/<tool>.", "« {{scope}} » n’est pas un périmètre : builtin:<étape>, plugin:<id> ou import:<source>/<outil>.";
        /// `checklist_rules.problem_scope_twice`
        RProblemScopeTwice => "The scope {{scope}} is named twice.", "Le périmètre {{scope}} est nommé deux fois.";
        /// `checklist_rules.problem_threshold_needed`
        RProblemThresholdNeeded => "State a threshold for at least one severity — \"no plaintext secret\" is every count at zero.", "Indiquez un seuil pour au moins une sévérité — « aucun secret en clair » : chaque compte à zéro.";
        /// `checklist_rules.problem_max_open`
        RProblemMaxOpen => "{{severity}}: the most open issues is a whole number from 0 to {{max}}.", "{{severity}} : le nombre maximal de problèmes ouverts est un entier de 0 à {{max}}.";
        /// `checklist_rules.problem_resolved_ratio`
        RProblemResolvedRatio => "{{severity}}: the share resolved is a ratio from 0 to 1, four decimals at most — 0.6 for 60%.", "{{severity}} : la part résolue est un ratio de 0 à 1, quatre décimales au plus — 0,6 pour 60 %.";
        /// `checklist_rules.problem_metric`
        RProblemMetric => "Choose what the coverage counts: lines or branches.", "Choisissez ce que la couverture compte : les lignes ou les branches.";
        /// `checklist_rules.problem_minimum_ratio`
        RProblemMinimumRatio => "State the minimum coverage: a ratio above 0 and up to 1, four decimals at most — 0.8 for 80%.", "Indiquez la couverture minimale : un ratio au-dessus de 0 et jusqu’à 1, quatre décimales au plus — 0,8 pour 80 %.";
        /// `checklist_rules.problem_aggregation`
        RProblemAggregation => "Choose whether every repository must meet it, or the project weighted by size.", "Choisissez si chaque dépôt doit l’atteindre, ou le projet pondéré par la taille.";
        /// `checklist_rules.summary_scope_include`
        RSummaryScopeInclude => "Only the packages matching {{patterns}}", "Seulement les paquets correspondant à {{patterns}}";
        /// `checklist_rules.summary_scope_exclude`
        RSummaryScopeExclude => "Except the packages matching {{patterns}}", "Sauf les paquets correspondant à {{patterns}}";
        /// `checklist_rules.problem_coverage_patterns_count`
        RProblemCoveragePatternsCount => "A coverage scope lists at most {{max}} patterns in each of its lists.", "Un périmètre de couverture compte au plus {{max}} motifs dans chacune de ses listes.";
        /// `checklist_rules.problem_coverage_pattern`
        RProblemCoveragePattern => "\"{{pattern}}\" is no pattern over package paths: segments separated by / (org/example/service, not org.example.service), ** as a whole segment, * within one, no leading or trailing slash, no ?, brackets or braces.", "« {{pattern}} » n’est pas un motif sur les chemins des paquets : des segments séparés par / (org/example/service, pas org.example.service), ** comme segment entier, * au sein d’un segment, sans barre oblique au début ni à la fin, sans ?, crochets ni accolades.";
        /// `checklist_rules.problem_coverage_pattern_twice`
        RProblemCoveragePatternTwice => "The pattern {{pattern}} is listed twice.", "Le motif {{pattern}} figure deux fois.";
        /// `checklist_rules.problem_pattern`
        RProblemPattern => "Name the suites: a pattern of 1 to {{max}} characters, * for any run and ? for one.", "Nommez les suites : un motif de 1 à {{max}} caractères, * pour une suite quelconque et ? pour un seul.";
        /// `checklist_rules.problem_suite_patterns_count`
        RProblemSuitePatternsCount => "A test rule names at most {{max}} suite patterns.", "Une règle de tests nomme au plus {{max}} motifs de suites.";
        /// `checklist_rules.problem_minimum_tests`
        RProblemMinimumTests => "State the least number of tests the suites must run: a whole number, 1 to {{max}}.", "Indiquez le nombre minimal de tests que les suites doivent exécuter : un entier, de 1 à {{max}}.";
        /// `checklist_rules.problem_components_count`
        RProblemComponentsCount => "Declare 1 to {{max}} packages.", "Déclarez de 1 à {{max}} paquets.";
        /// `checklist_rules.problem_purl`
        RProblemPurl => "\"{{prefix}}\" is no package URL without its version: pkg:type/namespace/name, no space, no @, at most {{max}} characters.", "« {{prefix}} » n’est pas une URL de paquet sans sa version : pkg:type/espace/nom, sans espace, sans @, {{max}} caractères au plus.";
        /// `checklist_rules.problem_purl_twice`
        RProblemPurlTwice => "The package {{prefix}} is declared twice.", "Le paquet {{prefix}} est déclaré deux fois.";
        /// `checklist_rules.problem_versions`
        RProblemVersions => "{{prefix}}: list 1 to {{max}} allowed versions, separated by commas.", "{{prefix}} : indiquez de 1 à {{max}} versions autorisées, séparées par des virgules.";
        /// `checklist_rules.problem_version_length`
        RProblemVersionLength => "{{prefix}}: an allowed version is at most {{max}} characters.", "{{prefix}} : une version autorisée compte au plus {{max}} caractères.";
        /// `checklist_rules.problem_minimum_approvals`
        RProblemMinimumApprovals => "State how many people other than the author must approve a change: a whole number, 1 to {{max}}.", "Indiquez combien de personnes autres que l'auteur doivent approuver un changement : un nombre entier, de 1 à {{max}}.";
        /// `checklist_rules.problem_window_days`
        RProblemWindowDays => "State how far back merged changes are counted: a whole number of days, {{min}} to {{max}}.", "Indiquez sur combien de jours les changements fusionnés sont comptés : un nombre entier, de {{min}} à {{max}}.";
        /// `checklist_rules.problem_review_share`
        RProblemReviewShare => "State the share of merged changes that must be approved: a ratio above 0 and up to 1, four decimals at most — 1 for every one.", "Indiquez la part des changements fusionnés qui doivent être approuvés : un ratio supérieur à 0 et jusqu'à 1, quatre décimales au plus — 1 pour tous.";
        /// `checklist_rules.problem_branch`
        RProblemBranch => "A branch name as Git writes it, at most {{max}} characters: no space, none of ~ ^ : ? * [ \\, no .. — or leave it blank for the default branch.", "Un nom de branche tel que Git l'écrit, au plus {{max}} caractères : pas d'espace, aucun de ~ ^ : ? * [ \\, pas de .. — ou laissez vide pour la branche par défaut.";
        /// `checklist_rules.problem_version_range`
        RProblemVersionRange => "{{prefix}}: a version range is read in Maven's order and applies to a pkg:maven/ package only — list the versions it allows.", "{{prefix}} : une plage de versions se lit dans l'ordre de Maven et ne vaut que pour un paquet pkg:maven/ — listez les versions qu'il autorise.";
        /// `checklist_cells.shared`
        CellShared => "{{cell}} (the master of a formula shared across {{range}})", "{{cell}} (la cellule maîtresse d'une formule partagée sur {{range}})";
        /// `checklist_cells.array`
        CellArray => "{{cell}} (an array formula over {{range}})", "{{cell}} (une formule matricielle sur {{range}})";
        /// `common.download`
        CommonDownload => "Download", "Télécharger";
        /// `common.cancel`
        CommonCancel => "Cancel", "Annuler";
        /// `common.loading`
        CommonLoading => "Loading...", "Chargement...";
        /// `common.actions`
        CommonActions => "Actions", "Actions";
        /// `menu.checklist_templates`
        MenuChecklistTemplates => "Checklist templates", "Modèles de checklists";

        /// (new) The link from a project's page.
        ProjectLink => "Security checklist", "Checklist de sécurité";
        /// (new) A file fetched, offered to save.
        SaveFile => "Save {{name}}", "Enregistrer {{name}}";
        /// (new) The file picked is over the route's ceiling, refused before it is sent.
        FileTooLarge => "{{name}} is {{size}} bytes; this route accepts at most {{limit}} bytes.", "{{name}} fait {{size}} octets ; cette route en accepte au plus {{limit}}.";
        /// (new) The rule editor's JSON field.
        RuleJson => "The rule, as JSON — read here by the same rules the server applies", "La règle, en JSON — lue ici selon les règles mêmes du serveur";
        /// (new)
        RuleNotJson => "This is not JSON yet: {{detail}}", "Ce n'est pas encore du JSON : {{detail}}";
        /// (new)
        RuleRefused => "Refused as it stands: {{detail}}", "Refusée en l'état : {{detail}}";
        /// (new)
        RuleReads => "Reads as: {{kind}}, evidence at most {{days}} days old, rule sha256 {{digest}}.", "Se lit : {{kind}}, preuves d'au plus {{days}} jours, règle sha256 {{digest}}.";
        /// (new) A kind's skeleton: every parameter named, none assumed.
        RuleStartFrom => "Start from the parameters of", "Partir des paramètres de";
        /// (new)
        RuleSkeletonHint => "Every parameter is named and left empty but the maximum age: state each — none is assumed.", "Chaque paramètre est nommé et laissé vide, sauf l'âge maximal : renseignez-les tous — aucun n'est supposé.";
        /// (new)
        PairNone => "—", "—";
        /// (new) The measured evidence, as it was stored.
        MeasuredEvidenceStored => "The evidence, as it was judged and stored", "Les preuves, telles qu'elles ont été jugées et enregistrées";
        /// (new)
        TemplateWord => "the template's word: {{word}}", "mot du modèle : {{word}}";
        /// (new)
        ReturnReason => "Returned: {{reason}}", "Renvoyée : {{reason}}";
        /// (new)
        DigestOf => "evidence sha256 {{digest}}", "preuves sha256 {{digest}}";
        /// (new)
        Prepare => "Prepare the download", "Préparer le téléchargement";
        /// (new) Decision 0051: the panel of a model's suggestions.
        STitle => "A model's suggestions", "Suggestions d'un modèle";
        /// (new)
        SIntro => "A model reads excerpts of the project's source and suggests an answer, with the code it rests on. A suggestion is never an answer: it counts for nothing until a person writes an answer from it, and that answer is the person's.", "Un modèle lit des extraits du code source du projet et suggère une réponse, avec le code sur lequel elle repose. Une suggestion n'est jamais une réponse : elle ne compte pour rien tant qu'une personne n'en a pas écrit une réponse, et cette réponse est celle de la personne.";
        /// (new)
        SOff => "Suggestions are off on this installation: a platform governor switches them on, with the model's provider.", "Les suggestions sont désactivées sur cette installation : un gouverneur de la plateforme les active, avec le fournisseur du modèle.";
        /// (new)
        SExcerptsOn => "The project's scans read source excerpts for a model.", "Les scans du projet lisent des extraits du code source pour un modèle.";
        /// (new)
        SExcerptsOff => "The project's scans read no source excerpt: a model has nothing to read.", "Les scans du projet ne lisent aucun extrait du code source : un modèle n'a rien à lire.";
        /// (new)
        SExcerptsEnable => "Read source excerpts at the next scans", "Lire des extraits du code aux prochains scans";
        /// (new)
        SExcerptsDisable => "Stop reading source excerpts", "Ne plus lire d'extraits du code";
        /// (new)
        SChapters => "Chapters to ask about", "Chapitres à soumettre";
        /// (new)
        SChapter => "{{chapter}} — {{lines}} line(s)", "{{chapter}} — {{lines}} ligne(s)";
        /// (new)
        SChapterNoExcerpts => "{{chapter}} — {{lines}} line(s), no excerpt read: not sent", "{{chapter}} — {{lines}} ligne(s), aucun extrait lu : non envoyé";
        /// (new)
        SAskBtn => "Ask the model", "Interroger le modèle";
        /// (new)
        SAsked => "The model is asked; its suggestions appear here as each chapter ends.", "Le modèle est interrogé ; ses suggestions apparaissent ici à la fin de chaque chapitre.";
        /// (new)
        SRequests => "Requests", "Demandes";
        /// (new)
        SRequest => "Request {{id}} by {{who}} on {{at}} — {{model}}, prompt {{prompt}}", "Demande {{id}} de {{who}} le {{at}} — {{model}}, consigne {{prompt}}";
        /// (new)
        SStatusRunning => "running", "en cours";
        /// (new)
        SStatusCompleted => "completed", "terminée";
        /// (new)
        SStatusInterrupted => "interrupted", "interrompue";
        /// (new)
        SOutcomeSuggested => "{{chapter}}: {{count}} suggestion(s)", "{{chapter}} : {{count}} suggestion(s)";
        /// (new)
        SOutcomeFailed => "{{chapter}}: no suggestion — the model failed ({{error}})", "{{chapter}} : aucune suggestion — le modèle a échoué ({{error}})";
        /// (new)
        SOutcomeNoExcerpts => "{{chapter}}: not sent, no excerpt read", "{{chapter}} : non envoyé, aucun extrait lu";
        /// (new)
        SOutcomeNothing => "{{chapter}}: nothing to ask", "{{chapter}} : rien à demander";
        /// (new)
        SExchangeBtn => "Download what was sent and answered", "Télécharger ce qui a été envoyé et répondu";
        /// (new) The marker every suggestion carries.
        SMarker => "Model's suggestion — not an answer", "Suggestion d'un modèle — pas une réponse";
        /// (new)
        SBy => "{{model}}, {{at}}", "{{model}}, {{at}}";
        /// (new)
        SValueYes => "suggests: yes", "suggère : oui";
        /// (new)
        SValueNo => "suggests: no", "suggère : non";
        /// (new)
        SValueNotApplicable => "suggests: not applicable", "suggère : non applicable";
        /// (new)
        SValueUndetermined => "cannot tell", "ne peut pas trancher";
        /// (new)
        SSupported => "rests on quoted code", "repose sur du code cité";
        /// (new)
        SUnsupported => "unsupported — no quote checked: write your own reason", "non étayée — aucune citation vérifiée : écrivez votre propre motif";
        /// (new)
        SCitationsDropped => "{{dropped}} citation(s) of {{offered}} dropped: not found in the code sent", "{{dropped}} citation(s) sur {{offered}} écartée(s) : introuvable(s) dans le code envoyé";
        /// (new)
        SCitation => "{{repository}} — {{path}}, lines {{start}}–{{end}}", "{{repository}} — {{path}}, lignes {{start}}–{{end}}";
        /// (new)
        SAcceptBtn => "Answer as suggested", "Répondre comme suggéré";
        /// (new)
        SEditBtn => "Write an answer from it", "En écrire une réponse";
        /// (new)
        SDismissBtn => "Dismiss", "Écarter";
        /// (new)
        SDismissed => "Dismissed by {{who}} on {{at}}", "Écartée par {{who}} le {{at}}";
        /// (new)
        SAccepted => "The current answer was written from this suggestion.", "La réponse actuelle a été écrite à partir de cette suggestion.";
        /// (new)
        SFromSuggestion => "Written from a model's suggestion: the answer is yours, and names it.", "Écrite à partir de la suggestion d'un modèle : la réponse est la vôtre, et la nomme.";
        /// (new)
        SNone => "No suggestion yet.", "Aucune suggestion pour l'instant.";
        /// (new) The progress view.
        GTitle => "Progress across revisions", "Progression d'une révision à l'autre";
        /// (new)
        GIntro => "Each revision of this template, chapter by chapter: the lines met, who answered them — a person, Vectispire's measurement, a person from a model's suggestion — and what changed since the revision before.", "Chaque révision de ce modèle, chapitre par chapitre : les lignes satisfaites, qui y a répondu — une personne, la mesure de Vectispire, une personne à partir de la suggestion d'un modèle — et ce qui a changé depuis la révision précédente.";
        /// (new)
        GShowBtn => "Show the progress", "Afficher la progression";
        /// (new)
        GRevision => "Revision {{revision}} — {{status}}, version {{version}}", "Révision {{revision}} — {{status}}, version {{version}}";
        /// (new)
        GCarried => "opened from revision {{revision}} of {{template}}", "ouverte depuis la révision {{revision}} de {{template}}";
        /// (new)
        GDomain => "Chapter", "Chapitre";
        /// (new)
        GLines => "Lines", "Lignes";
        /// (new)
        GYes => "Yes (person / measured / from a suggestion)", "Oui (personne / mesuré / depuis une suggestion)";
        /// (new)
        GNo => "No", "Non";
        /// (new)
        GNotApplicable => "Not applicable", "Non applicable";
        /// (new)
        GUnanswered => "Unanswered", "Sans réponse";
        /// (new)
        GAgreement => "Suggested / kept / reworded / answered otherwise", "Suggérées / gardées / reformulées / autrement répondues";
        /// (new)
        GChanges => "Changes since the revision before", "Changements depuis la révision précédente";
        /// (new)
        GNoChange => "No answer changed.", "Aucune réponse n'a changé.";
        /// (new)
        GChange => "{{key}}: {{from}} → {{to}}", "{{key}} : {{from}} → {{to}}";
        /// (new)
        GRegression => "regression", "régression";
        /// (new)
        GImprovement => "improvement", "amélioration";
        /// (new)
        GNewlyNotApplicable => "now not applicable", "désormais non applicable";
        /// (new)
        GTextChanged => "line reworded", "ligne reformulée";
        /// (new) The evidence bundle.
        BBundleBtn => "Download the evidence bundle", "Télécharger le paquet de preuves";
        /// (new)
        BBundleExchangesBtn => "…with the model exchanges", "…avec les échanges avec le modèle";
        /// (new) The refusals of decision 0051's routes.
        SConflictOff => "Suggestions are off on this installation.", "Les suggestions sont désactivées sur cette installation.";
        /// (new)
        SConflictRunning => "A request is still running on this project: the model answers one at a time. Ask again once it ends.", "Une demande est encore en cours sur ce projet : le modèle répond à une demande à la fois. Redemandez quand elle se termine.";
        /// (new)
        SConflictDismissed => "This suggestion was dismissed: it is no longer answered from.", "Cette suggestion a été écartée : on n'en écrit plus de réponse.";
        /// (new)
        SConflictUnsupported => "This suggestion quotes no code that was checked: write your own reason before answering from it.", "Cette suggestion ne cite aucun code vérifié : écrivez votre propre motif avant d'en écrire une réponse.";
        /// (new)
        BConflictTooLarge => "The bundle would exceed what one archive holds: download the document and the proofs one by one.", "Le paquet dépasserait ce qu'une archive contient : téléchargez le document et les preuves un par un.";
        /// (new) Two templates side by side.
        OTemplates => "Open checklists", "Checklists ouvertes";
        /// (new)
        OTemplate => "{{name}} — revision {{revision}} ({{status}})", "{{name}} — révision {{revision}} ({{status}})";
        /// (new)
        OShowBtn => "Show", "Afficher";
        /// (new)
        OAnotherTitle => "Open another template", "Ouvrir un autre modèle";
        /// (new)
        OAnotherExplain => "A project holds one open revision per template: another template opens beside this one.", "Un projet tient une révision ouverte par modèle : un autre modèle s'ouvre à côté de celui-ci.";
        /// (new)
        OCarryFrom => "Carry the answers of", "Reprendre les réponses de";
        /// (new)
        OCarryNone => "nothing — start empty", "rien — partir de zéro";
    }
}
