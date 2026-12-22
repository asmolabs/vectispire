# Description du contrôle

Ce que Vectispire garantit quand on s'appuie sur lui comme contrôle, ce qu'il ne garantit pas, et à
quelles exigences d'ISO/IEC 27001:2022, de NIS2 et de DORA il contribue. Écrit pour un auditeur, un
propriétaire de risque ou un responsable de la sécurité qui décide du poids que ses résultats peuvent
porter. *(Vectispire 2.0.0.)*

Chaque affirmation nomme le mécanisme qui la porte — une page de ce guide, une route de l'API ou un module
du code sous `vectispire-rust/` — pour qu'elle se vérifie au lieu de se croire. Quand une affirmation
dépend d'un réglage, le réglage est nommé ; quand elle ne tient pas, elle est dans
[Limites connues](#limites-connues).

## Le contrôle en un paragraphe

Vectispire passe cinq analyseurs libres sur les dépôts et les images de conteneur qui y sont
enregistrés — Syft (inventaire des composants), Grype (vulnérabilités connues), Gitleaks (secrets),
Semgrep (motifs de code) et Checkov (infrastructure as code) —, garde ce que chacun a trouvé sous forme
d'issues, laisse des personnes les trier par des décisions enregistrées et, par défaut, prises à deux, et
répond à la question d'un pipeline CI — *ce build doit-il échouer ?* — selon une politique stockée. Tout ce
qu'il décide est écrit dans un journal d'audit chaîné par hachage, et ce qu'il remet — les preuves d'un
scan, l'export d'un projet, le paquet de preuves de conformité — est signé, pour être
[vérifié hors ligne](auditors.fr.md) sans faire confiance à l'installation qui l'a produit.

C'est un **contrôle technique de détection et de prévention** des faiblesses connues du code, des
dépendances, des images et des définitions d'infrastructure. Ce n'est pas, à lui seul, un processus de
gestion des vulnérabilités : qui corrige quoi, pour quand, et qui peut accepter un risque relèvent de
l'organisation, et Vectispire l'enregistre.

## Périmètre

| Dans le périmètre | Hors périmètre |
|---|---|
| Les dépôts et images **enregistrés** dans l'installation, scannés par le worker intégré ou par des agents | Ce qui n'est pas enregistré : l'inventaire des forges montre les dépôts jamais importés, mais rien n'est scanné tant qu'il ne l'est pas ([Couverture des scans](scan-coverage.fr.md#forges-depots-jamais-importes)) |
| Les vulnérabilités connues des composants que Syft identifie, les secrets qui répondent aux règles de Gitleaks, le code qui répond aux règles Semgrep installées, les erreurs de configuration IaC que Checkov connaît | Les systèmes en fonctionnement : pas de test dynamique (DAST), pas de scan réseau, pas de détection à l'exécution, pas de test d'intrusion |
| Les constats importés d'autres outils par des sources SARIF déclarées et des plugins | Les juger : ils sont gardés tels qu'importés, et ne comptent pour la barrière que si la politique le dit (`include_plugins`, désactivé par défaut) |
| Le périmètre certifié tel que déclaré dans les réglages, comparé à ce qui est tenu ([Périmètre certifié](certified-scope.fr.md)) | Prouver que le nombre déclaré est juste : il est recopié de votre document de périmètre |

## Ce que veut dire une barrière verte — et ce qu'elle ne veut pas dire

`POST /api/v1/gate` répond pour une cible selon la politique **stockée et versionnée** qui s'y applique
(globale, ou propre à la cible) ; une requête peut la durcir, jamais l'assouplir
([Barrière CI](../integrations/ci-gate.fr.md), `vectispire_domain::gate`). Chaque réponse est gardée dans
le registre des verdicts (`GET /api/v1/gate/verdicts`), refus compris — un refus est la preuve que le
contrôle tourne.

**Un verdict vert veut dire** : au moment de la requête, le dernier scan de la cible est allé à son terme,
et aucune de ses issues ouvertes n'enfreint la politique en vigueur — que le verdict nomme, avec sa
version.

**Un verdict vert ne veut pas dire** :

- que la cible n'a aucune vulnérabilité — seulement aucune que les analyseurs ont trouvée et que la
  politique compte. Une politique peut ne compter que les issues corrigeables, un seuil au-dessus de
  *faible*, ou laisser de côté les issues triées ;
- que chaque analyseur a tourné au dernier scan. La barrière refuse une cible dont les scans ne sont jamais
  allés à leur terme (*une cible que personne n'a examinée ne passe jamais*, règle `observation`), mais un
  scanner en échec dans un scan par ailleurs terminé se voit dans la
  [Couverture des scans](scan-coverage.fr.md), pas dans le verdict ;
- que la qualité du code a été jugée — les constats de qualité ne font jamais échouer un build, par
  construction ([Qualité du code](quality.fr.md)) ;
- que le pipeline l'a suivi. La barrière répond ; faire échouer le build est l'affaire du pipeline, et un
  pipeline qui ignore la réponse ne laisse que le registre comme preuve.

## Absent n'est pas vide

Un analyseur qui échoue ne rapporte **rien**, jamais une liste vide : une liste vide veut dire *il a
tourné et n'a rien trouvé* et résout le backlog ; un résultat absent laisse le backlog tel quel et marque
l'étape en échec (`vectispire_domain::scan_artifacts`, `vectispire_domain::scan_result` ;
[Un scan échoué n'est pas un scan propre](scans.fr.md#un-scan-echoue-nest-pas-un-scan-propre)). Un scan dont
toutes les étapes sont absentes est **échoué**, pas terminé. La même règle traverse les rapports : un
contrôle que personne n'a scanné se lit *sans donnée*, jamais *conforme*
([Sans donnée n'est pas conforme](compliance.fr.md#sans-donnee-nest-pas-conforme)), et la couverture a trois
états par scanner — a tourné, a échoué, n'a jamais tourné (`GET /api/v1/scan-coverage`,
`vectispire_domain::scan_coverage`).

## Des décisions prises à deux

**La double validation** est active sauf si le gouverneur de la plateforme la coupe
(`triage_four_eyes_required`, `true` par défaut, `vectispire_domain::triage`) : les trois statuts qui
écartent une issue de la barrière — *non affecté*, *ne sera pas corrigé — risque accepté*, *corrigé* — sont
demandés par une personne et accordés par une autre, qui accorde le statut demandé ou aucun
([Double validation](../administration/four-eyes.fr.md)). L'approbateur doit être indépendant du
demandeur : une approbation est refusée quand le demandeur a créé le compte de l'approbateur, réinitialisé
son mot de passe ou changé son rôle dans la fenêtre (30 jours sauf réglage). Le gouverneur, qui peut couper
la règle, ne peut pas trier du tout : aucun rôle ne tient les deux moitiés. La couper abaisse le contrôle de
gouvernance NIS2 de la vue conformité
([Des réglages de la plateforme plafonnent certains contrôles](compliance.fr.md#des-reglages-de-la-plateforme-plafonnent-certains-controles))
et est audité.

**Une acceptation de risque porte toujours une date de réexamen**, et le registre des exceptions compte
celles qui sont échues et celles jamais réexaminées depuis leur octroi (`GET /api/v1/exceptions`,
[Exceptions](exceptions.fr.md)).

**Les règles de triage permanentes** décident les issues à venir d'un genre, dans un périmètre, jusqu'à une
date de réexamen au plus à un an ; elles passent en approbation exactement là où la décision qu'elles
répètent y passerait, et une règle sur des secrets demande toujours deux personnes, quel que soit le
réglage. Une règle ne cache jamais un constat : l'issue est créée et réglée *par la règle permanente n°N*,
comptée et exportée comme les autres, et révoquer la règle rouvre chaque issue qu'elle a réglée
([Règles de triage permanentes](issues.fr.md#standing-triage-rules), `vectispire_domain::triage_rules`).

## La chaîne d'audit et son ancrage

Chaque action qui compte pour la sécurité est écrite dans un journal d'audit dont chaque entrée porte le
hachage de la précédente (`vectispire_domain::audit`, [Journal d'audit](../administration/audit-log.fr.md)).
La chaîne rend une modification ou une suppression au milieu **visible** — elle ne l'empêche pas. Deux
réglages ferment ce qu'une chaîne ne voit pas :

- **le miroir** (`VECTISPIRE_AUDIT_MIRROR`) : chaque entrée ajoutée aussi en ligne JSON hors de la base,
  vers un stockage où l'on peut ajouter mais pas modifier ;
- **l'ancrage** (`VECTISPIRE_AUDIT_TSA_URL`, `VECTISPIRE_AUDIT_TSA_CERT_FILE`) : la tête de la chaîne
  envoyée chaque heure, si elle a bougé, à une autorité d'horodatage RFC 3161, dont le jeton signé est
  gardé (`vectispire_domain::audit_anchor`, `GET /api/v1/audit-log/anchors`). Supprimer les dernières
  entrées, ou réécrire le journal en entier, contredit alors un jeton signé par un tiers.

Les deux sont **désactivés tant qu'ils ne sont pas configurés**. Sans eux, qui tient la base peut réécrire
toute la chaîne et en laisser une valide ; l'écran de vérification dit combien de copies le journal a,
plutôt que d'en laisser supposer davantage.

## Des preuves qu'un auditeur vérifie sans nous

| Preuve | Route | Signée | Vérifiée hors ligne par |
|---|---|---|---|
| Le paquet de preuves d'un scan : commit ou digest d'image scanné, digest d'image, version, code de sortie et entrées de chaque analyseur, et sa sortie brute | `GET /api/v1/scans/{id}/evidence` ([Exports](exports.fr.md#scan-evidence)) | le manifeste, qui liste le SHA-256 de chaque fichier brut | `vectispire-verify` |
| L'export d'un projet | `GET /api/v1/projects/{id}/export` | oui | `vectispire-verify` |
| Le paquet de preuves de conformité, qui porte le journal d'audit et ses ancrages | `GET /api/v1/compliance/evidence-bundle.zip` ([Conformité](compliance.fr.md#le-paquet-de-preuves)) | le manifeste et les documents principaux | `vectispire-verify`, les ancrages contre le certificat de l'autorité |
| Le dossier d'audit d'une période : exceptions et leurs deux personnes, décisions, journal d'audit, couverture | `GET /api/v1/audit-log/dossier.zip` ([Journal d'audit](../administration/audit-log.fr.md#the-audit-dossier-of-a-period)) | le manifeste, qui liste le SHA-256 de chaque fichier | `vectispire-verify` ; la chaîne elle-même par le paquet de preuves de conformité |
| Le dossier de transparence : ce que l'installation exécute, et les SBOM des binaires de Vectispire | `GET /api/v1/transparency/dossier.zip` | le manifeste, qui liste le SHA-256 de chaque fichier | `vectispire-verify` |

Les signatures sont faites par la clé de l'installation et vérifiées contre la clé publique **obtenue à
part et épinglée** (`GET /api/v1/crypto/public-key.pub` ; après une rotation,
`GET /api/v1/crypto/public-keys`). Le vérificateur (`vectispire-rust/crates/vectispire-verify`) ne lie aucun
pilote de base de données ni aucun client réseau ; il est joint à chaque version avec une signature
Sigstore ([Guide de l'auditeur](auditors.fr.md)). Les altérations qu'il doit attraper — un octet changé,
un fichier ajouté ou retiré, une entrée supprimée ou déplacée, un ancrage qui ne correspond plus — sont sa
suite de tests (`crates/vectispire-verify/tests/tampering.rs`).

Un accès en lecture pour un audit ne demande pas de captures d'écran : le rôle **Auditeur** lit le parc et
ne change rien, le **Lecteur du journal d'audit** lit le journal d'audit et rien d'autre
([Utilisateurs et équipes](../administration/users-and-teams.fr.md)).

## L'outil lui-même

| | Où |
|---|---|
| OWASP ASVS 5.0.0 niveau 2 : chaque exigence avec son statut, son mécanisme et le test qui échoue sans lui | [Registre ASVS niveau 2](../reference/asvs-register.fr.md) |
| Les images signées, leur SBOM et leur provenance de build, les binaires signés | [Guide de l'auditeur — vérifier Vectispire lui-même](auditors.fr.md#verifying-vectispire-itself) |
| Scan dynamique automatisé (OWASP ZAP, passif et actif, connecté) du plan de contrôle en fonctionnement, et la session d'un compte contre les cibles d'un autre | Chaque nuit, `.github/workflows/zap-rust.yml` ; les alertes acceptées avec leur raison dans `vectispire-rust/zap/accepted-alerts.txt` ([pipeline](https://github.com/asmolabs/vectispire/blob/main/docs/fr/CI_RUST.fr.md#dast-owasp-zap)) |
| Test d'intrusion indépendant | **Pas encore réalisé** pour la 2.0.0 — le scan automatisé ci-dessus n'en est pas un : il trouve ce que ses règles cherchent, ne connaît aucune règle métier de Vectispire et n'enchaîne rien |

## Limites connues

**Ce que les analyseurs ne voient pas.** Vectispire trouve ce que trouvent ses cinq analyseurs, et hérite
de leurs angles morts :

- Grype rapproche les composants que Syft identifie de sa base de vulnérabilités : du code recopié dans un
  dépôt, une bibliothèque liée statiquement ou un binaire sans métadonnées de paquet n'est pas identifié,
  et une vulnérabilité pas encore dans la base n'est pas trouvée. La date de construction de la base est
  dans les preuves de chaque scan.
- Semgrep trouve ce que décrivent les règles installées, dans les langages qu'elles couvrent ; les règles
  « audit » et de faible confiance du catalogue amont sont écartées, sauf choix explicite de les garder.
  Les langages que les règles atteignent, et les écosystèmes du parc qu'elles n'atteignent pas, sont
  `GET /api/v1/rule-sets/coverage`.
- Gitleaks reconnaît des motifs : il ne distingue pas un exemple d'une vraie clé, et ne trouve pas un
  secret qu'aucune règle ne décrit. La valeur d'un secret n'est jamais stockée : un relecteur ne peut pas la
  vérifier dans Vectispire.
- Checkov lit les fichiers d'infrastructure as code, pas l'infrastructure déployée. Les images ne sont
  scannées que par Syft et Grype.
- **La précision des résultats n'est pas encore mesurée** : les détections, les manques et les faux
  positifs sur des projets aux failles connues sont prévus, pas encore publiés.

**Ce que les rapports de couverture ne peuvent pas dire.** Syft et Grype enregistrent un échec sous une
seule étape : un inventaire échoué compte contre les deux ; un scan antérieur à l'enregistrement des types
examinés (un ancien scan Vectispire 1) ne prouve que son SBOM
([Couverture des scans](scan-coverage.fr.md#limites-connues)). Rien n'est scanné qui n'est pas enregistré.

**Ce que le vérificateur ne contrôle pas.** Pas de révocation des certificats : une clé ou un certificat
d'horodatage épinglé est cru tel qu'épinglé, le vérificateur ne faisant aucun appel réseau. Un journal
d'audit seul n'est pas signé — il prouve sa cohérence, pas son origine. Un ancrage date la tête de la
chaîne, pas chaque entrée : les entrées écrites après le dernier ancrage ne sont protégées que par la chaîne
jusqu'au suivant. Une signature prouve quelle installation a produit les octets, **pas que les analyseurs
avaient raison** ([Guide de l'auditeur — limites](auditors.fr.md#limites)).

**Ce qui repose sur la clé de l'installation.** Qui tient la clé de signature du serveur peut signer
n'importe quoi au nom de l'installation ; épingler la clé publique protège d'un document substitué, pas de
l'installation elle-même. Après une rotation, les anciens documents se vérifient sous la clé qui les a
signés.

**Ce qui dépend de la configuration.** Ces réglages changent ce que le contrôle prouve, et appartiennent
à l'exploitant :

| Réglage | Désactivé ou absent veut dire |
|---|---|
| Double validation (`triage_four_eyes_required`) | une seule personne règle une décision de triage (les règles permanentes sur des secrets en demandent toujours deux) |
| Miroir d'audit (`VECTISPIRE_AUDIT_MIRROR`) | le journal d'audit n'a qu'une copie, dans la base qu'il enregistre |
| Autorité d'horodatage (`VECTISPIRE_AUDIT_TSA_URL`) | supprimer les dernières entrées, ou réécrire tout le journal, ne se détecte pas hors ligne |
| Clé de chiffrement (`ENCRYPTION_KEY`) | aucun identifiant ne peut être stocké (les routes qui en demandent un répondent `encryption-key-missing`) ; les contrôles des secrets sont plafonnés |
| Politique de barrière | le défaut intégré s'applique ; l'écran le montre à côté de ce qui est stocké |
| Nombre d'actifs déclaré du périmètre certifié | l'écart entre le périmètre et ce qui est tenu est *non déclaré*, pas nul |
| Fenêtre *Périmé après* de la couverture | 30 jours ; réglez-la sur votre propre obligation de scan (hebdomadaire, pour le RTS de DORA ci-dessous) |

**Ce qui suppose une seule instance.** Plusieurs instances du plan de contrôle partagent la base, la file,
la chaîne d'audit et ses ancrages. Mais les limites de connexion par adresse, le plafond des identifiants
refusés et le budget de requêtes d'une clé d'API sont comptés par processus : N instances admettent N fois
le chiffre ; et le retour d'une authentification unique doit arriver à l'instance qui l'a lancée
([Registre ASVS](../reference/asvs-register.fr.md), V2.4.1).

**Ce qui vient de l'horloge.** Les dates du journal d'audit, des scans et des verdicts sont celles de
l'horloge du serveur. Seule la date d'un ancrage est celle d'un tiers.

**Ce que l'outil n'est pas.** Vectispire ne corrige rien. Un statut *corrigé* est l'affirmation d'une
personne jusqu'au scan suivant : un constat revu rouvre son issue et efface ce statut
(`vectispire_domain::backlog`).

## Correspondance avec les référentiels

La correspondance dit à quelle exigence Vectispire **apporte des preuves**, jamais que l'utiliser la
satisfait : chacune demande aussi des politiques, des rôles et des décisions qui sont ceux de
l'organisation. La vue conformité mesure, pour chacun de ses six référentiels, quelques contrôles techniques à partir des mêmes
données ([Conformité](compliance.fr.md)) ; ce tableau en donne le raisonnement.

### ISO/IEC 27001:2022, annexe A

| Contrôle | Ce que Vectispire apporte | Mécanisme | Non couvert |
|---|---|---|---|
| **A.8.8** Gestion des vulnérabilités techniques | identifier les vulnérabilités connues des composants et des images, suivre chacune jusqu'à une décision et une date, les délais de correction contre des SLA, l'acceptation de risque avec date de réexamen | Grype et Syft ; [Constats et triage](issues.fr.md) ; [Délais de correction](remediation-delays.fr.md) ; [Exceptions](exceptions.fr.md) | les vulnérabilités des systèmes en fonctionnement et de ce qui n'est pas enregistré ; la correction elle-même |
| **A.8.28** Codage sécurisé | l'analyse statique du code, des secrets et de l'IaC à chaque scan, une barrière qu'un pipeline applique avant fusion ou publication | Semgrep, Gitleaks, Checkov ; [Barrière CI](../integrations/ci-gate.fr.md) | la relecture du code par des personnes, la formation, les règles de codage |
| **A.8.29** Tests de sécurité dans le développement et l'acceptation | un critère d'acceptation stocké et versionné appliqué à chaque build, et le registre de ses réponses | `POST /api/v1/gate`, `GET /api/v1/gate/verdicts` | les tests de sécurité fonctionnels et dynamiques |
| **A.8.25** Cycle de développement sécurisé | la preuve que les contrôles de sécurité tournent dans le pipeline et que le projet ne les contourne pas | la politique stockée de la barrière, qu'une requête ne peut pas assouplir | le reste du cycle |
| **A.8.9** Gestion des configurations | les erreurs de configuration des définitions d'infrastructure as code | Checkov | la configuration réellement déployée |
| **A.5.21** Gestion de la sécurité de l'information dans la chaîne d'approvisionnement TIC | un SBOM de chaque cible, les licences contre une politique, des documents VEX pour les clients | [Inventaire et licences](inventory-and-licenses.fr.md) ; [Conformité — exports](compliance.fr.md#exports-et-signatures) | l'évaluation et les contrats des fournisseurs |
| **A.5.17** Informations d'authentification | détecter les identifiants commités dans les dépôts (le catalogue de conformité range ce contrôle sous A.5.15) | Gitleaks ; les règles permanentes sur des secrets demandent toujours deux personnes | comment les identifiants sont émis, stockés et renouvelés ailleurs |
| **A.8.15** Journalisation (celle de Vectispire) | un enregistrement de chaque décision prise dans l'outil, dont l'altération se voit, et qui peut être ancré | [Journal d'audit](../administration/audit-log.fr.md) | la journalisation des autres systèmes de l'organisation |

La clause 6.1.3 d (déclaration d'applicabilité) est portée par l'écran
[Déclaration d'applicabilité](statement-of-applicability.fr.md).

### NIS2 — directive (UE) 2022/2555, article 21, paragraphe 2

| Mesure | Ce que Vectispire apporte | Mécanisme |
|---|---|---|
| **d)** la sécurité de la chaîne d'approvisionnement | les composants de chaque cible et leurs licences, des déclarations VEX pour ce qui est livré | SBOM, politique de licences, exports VEX |
| **e)** la sécurité de l'acquisition, du développement et de la maintenance des réseaux et des systèmes d'information, y compris le traitement des vulnérabilités | la détection, le triage en double validation, les échéances, les exceptions avec date de réexamen | tout le cycle de vie des issues ; [Exceptions](exceptions.fr.md) |
| **f)** des politiques et des procédures pour évaluer l'efficacité des mesures de gestion des risques en matière de cybersécurité | la preuve que le contrôle a tourné, et sur quoi : la couverture par scanner, le registre des verdicts et ses refus, des preuves signées | [Couverture des scans](scan-coverage.fr.md), `GET /api/v1/gate/verdicts`, [Guide de l'auditeur](auditors.fr.md) |

Les autres mesures de l'article 21, paragraphe 2 — gestion des incidents, continuité d'activité, sécurité
des ressources humaines, politique de cryptographie, authentification multifacteur des propres systèmes de
l'organisation — ne sont pas portées par ce que produit Vectispire.

### DORA — règlement (UE) 2022/2554

| Article | Ce que Vectispire apporte | Mécanisme |
|---|---|---|
| **Art. 8** Identification | un inventaire des composants logiciels par dépôt et par image, et l'écart entre le périmètre déclaré et ce qui est tenu | SBOM ; [Périmètre certifié](certified-scope.fr.md) |
| **Art. 9** Protection et prévention | des faiblesses connues trouvées avant la publication, et une barrière qui refuse le build | les scans et la barrière |
| **Art. 24–25** Tests de résilience opérationnelle numérique | parmi les tests que liste l'article 25 : évaluations et scans de vulnérabilité, analyses des logiciels libres, revues du code source (statiques) ; la trace qu'ils ont tourné, par cible et par scanner | les cinq analyseurs ; [Couverture des scans](scan-coverage.fr.md) ; les paquets de preuves |
| **Art. 28** Risque lié aux prestataires tiers de services TIC | les composants tiers de chaque cible, avec leurs licences et leurs vulnérabilités connues | SBOM, politique de licences, Grype |
| **Règlement délégué (UE) 2024/1774, art. 10** Gestion des vulnérabilités et des correctifs | des scans de vulnérabilité automatiques planifiés, le rapport de couverture tenant chaque cible à la fenêtre que vous fixez (hebdomadaire là où le règlement le demande) | scans planifiés ; *Périmé après* dans la [Couverture des scans](scan-coverage.fr.md) |

Les tests de pénétration fondés sur la menace (DORA, art. 26–27) et les tests d'intrusion que liste
l'article 25 sont hors de ce que fait Vectispire.

## Voir aussi

- [Guide de l'auditeur : vérifier hors ligne](auditors.fr.md)
- [Registre ASVS niveau 2](../reference/asvs-register.fr.md)
- [Conformité](compliance.fr.md) · [Déclaration d'applicabilité](statement-of-applicability.fr.md) ·
  [Périmètre certifié](certified-scope.fr.md)
