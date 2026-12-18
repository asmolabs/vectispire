# Évaluation de conformité

Le module de conformité de Vectispire (`ComplianceEngine`, `ComplianceService`, `EvidenceVaultService`, `ComplianceReportPdf`) rapporte ce que les analyses observent, et ce que la plateforme elle-même a activé, à un petit ensemble de contrôles techniques nommés d'après six référentiels :

- **Directive NIS 2** (UE 2022/2555 — Gestion des risques cyber & Sécurité de la chaîne d'approvisionnement)
- **Règlement DORA** (UE 2022/2554 — Résilience opérationnelle numérique pour le secteur financier)
- **ISO/IEC 27001:2022** (Système de management de la sécurité de l'information — Contrôles de l'Annexe A)
- **PCI-DSS v4.0** (Standard de sécurité des données de l'industrie des cartes de paiement)
- **Cyber Resilience Act (EU CRA)** (Règlement européen sur la cyber-résilience des produits numériques)
- **SOC 2** (AICPA Trust Services Criteria — Sécurité, Disponibilité et Confidentialité)

**Ce que cela couvre, et ce que cela ne couvre pas.** Chaque référentiel est représenté par
**quatre** contrôles techniques — 24 en tout (§2) —
chacun noté à partir des observations des analyses (vulnérabilités, secrets, SAST, IaC, présence d'un
SBOM, verdicts de la barrière) ou de la piste d'audit de cette instance, et plafonné par des réglages
de la plateforme (§4). Les référentiels
eux-mêmes sont bien plus vastes : l'Annexe A de l'ISO/IEC 27001:2022 compte à elle seule quatre-vingt-treize contrôles,
pour la plupart de gouvernance, de personnel, de fournisseurs et de sécurité physique, qu'aucun
scanner n'observe ; Vectispire en mesure quelques-uns parmi les contrôles technologiques. Un statut
`COMPLIANT` signifie ici « ce contrôle technique, tel que Vectispire le mesure, tient sur le parc
observé », non que l'organisation est conforme au référentiel. **Cela prépare une évaluation ; ce
n'en est pas une.** SOC 2 en particulier est un rapport d'auditeur (un Type II porte sur l'efficacité
des contrôles sur une période) : Vectispire produit des preuves qu'un auditeur peut utiliser, jamais
le rapport.

---

## 1. Architecture de Conformité & Flux de Données

```mermaid
sequenceDiagram
    autonumber
    actor Auditeur as Auditeur / RSSI / SecOps
    participant UI as Interface Angular (/compliance)
    participant Ctrl as ComplianceController
    participant Svc as ComplianceService
    participant Engine as ComplianceEngine (Domaine Pur)
    participant Vault as EvidenceVaultService
    participant PDF as ComplianceReportPdf

    Auditeur->>UI: Consulter la conformité / Exporter le paquet d'audit
    UI->>Ctrl: GET /api/v1/compliance/summary
    Ctrl->>Svc: getSummary(allowedVisibility)
    Svc->>Svc: Agrégation de la posture (Gate, Scans, Issues, SLA, AuditChain)
    Svc->>Engine: evaluateAll(PostureInput)
    Engine-->>Svc: List<ComplianceEvaluation> (Scores & Contrôles)
    Svc-->>Ctrl: ComplianceSummary
    Ctrl-->>UI: Synthèse JSON & Statuts des 6 Référentiels

    opt Export Rapport PDF Exécutif
        UI->>Ctrl: GET /api/v1/compliance/export.pdf
        Ctrl->>PDF: render(Subject, Evaluations)
        PDF-->>Ctrl: Rapport PDF Exécutif byte[]
        Ctrl-->>Auditeur: vectispire-compliance-report.pdf
    end

    opt Export du paquet de preuves signé (ZIP)
        UI->>Ctrl: GET /api/v1/compliance/evidence-bundle.zip
        Ctrl->>Vault: generateEvidenceBundle(username)
        Vault-->>Ctrl: Archive ZIP au manifeste signé
        Ctrl-->>Auditeur: vectispire-audit-evidence-bundle.zip
    end
```

**L'évaluation a lieu dans le domaine pur.** `ComplianceEngine` reçoit un `PostureInput` et rend des
évaluations ; il ne touche ni base, ni horloge, ni framework, si bien que chaque contrôle se teste
sans serveur, et que la même entrée donne le même verdict.

---

## 2. Référentiels et Cartographie des Contrôles

| Référentiel | Code Contrôle | Titre du Contrôle | Catégorie d'Évaluation |
|---|---|---|---|
| **NIS 2** | `NIS2-ART21-VULN` | Traitement et remédiation des vulnérabilités | `VULNERABILITY_MANAGEMENT` |
| **NIS 2** | `NIS2-ART21-SUPPLY` | Sécurité de la chaîne d'approvisionnement & SBOM | `SUPPLY_CHAIN` |
| **NIS 2** | `NIS2-ART21-CRYPTO` | Cryptographie & Gestion des secrets | `SECRETS_MANAGEMENT` |
| **NIS 2** | `NIS2-ART21-GOV` | Gouvernance de sécurité & Blocage Gate | `GOVERNANCE` |
| **DORA** | `DORA-ART09-ICT` | Gestion des risques TIC & Tests continus | `VULNERABILITY_MANAGEMENT` |
| **DORA** | `DORA-ART11-THIRD` | Risque lié aux tiers & Gouvernance des dépendances | `SUPPLY_CHAIN` |
| **DORA** | `DORA-ART13-SECRETS` | Contrôle d'accès & Prévention des fuites de secrets | `SECRETS_MANAGEMENT` |
| **DORA** | `DORA-ART16-INCIDENT` | Piste d'audit & Rétention des preuves | `AUDIT_AND_LOGGING` |
| **ISO 27001** | `ISO-A.8.8` | Gestion des vulnérabilités techniques | `VULNERABILITY_MANAGEMENT` |
| **ISO 27001** | `ISO-A.8.28` | Pratiques de développement sécurisé | `SECURE_CODING` |
| **ISO 27001** | `ISO-A.8.9` | Sécurité des configurations & Infrastructure-as-Code | `INFRASTRUCTURE_AS_CODE` |
| **ISO 27001** | `ISO-A.5.15` | Contrôle d'accès & Protection des secrets | `SECRETS_MANAGEMENT` |
| **PCI-DSS** | `PCI-REQ-6.3` | Sécurité dans le cycle de développement logiciel | `SECURE_CODING` |
| **PCI-DSS** | `PCI-REQ-6.4` | Remédiation des vulnérabilités publiques | `VULNERABILITY_MANAGEMENT` |
| **PCI-DSS** | `PCI-REQ-6.5` | Protection contre les failles logicielles & secrets | `SECRETS_MANAGEMENT` |
| **PCI-DSS** | `PCI-REQ-10.2` | Mise en œuvre des journaux d'audit | `AUDIT_AND_LOGGING` |
| **EU CRA** | `CRA-ART14-NOTIF` | Vulnérabilités activement exploitées — art. 14, §1 (CISA KEV) | `VULNERABILITY_MANAGEMENT` |
| **EU CRA** | `CRA-ANNEX1-SBOM` | SBOM lisible par machine — annexe I, partie II, point 1 | `SUPPLY_CHAIN` |
| **EU CRA** | `CRA-ART13-LIFECYCLE` | Composants tiers et période de support — art. 13, §5 et §8 | `SUPPLY_CHAIN` |
| **EU CRA** | `CRA-ANNEX1-VULN` | Traitement des vulnérabilités et mises à jour de sécurité — annexe I, partie II, point 2 ; art. 13, §8 | `VULNERABILITY_MANAGEMENT` |
| **SOC 2** | `SOC2-CC6.8` | Prévention des modifications non autorisées & Code malveillant | `SECURE_CODING` |
| **SOC 2** | `SOC2-CC7.1` | Évaluation des vulnérabilités & Détection des menaces | `VULNERABILITY_MANAGEMENT` |
| **SOC 2** | `SOC2-CC6.6` | Sécurité des accès logiques & Gestion des secrets | `SECRETS_MANAGEMENT` |
| **SOC 2** | `SOC2-CC7.2` | Surveillance des incidents & Traçabilité d'audit à altération détectable | `AUDIT_AND_LOGGING` |

**Les codes CRA suivent le texte adopté.** Chacun nomme la disposition du règlement (UE) 2024/2847 que
son titre cite en premier : le signalement des vulnérabilités activement exploitées à l'article 14 —
applicable depuis le 11 septembre 2026, le reste du règlement à partir du 11 décembre 2027 — les
obligations du fabricant à l'article 13, le SBOM et le traitement des vulnérabilités à l'annexe I,
partie II. Jusqu'à la version qui suit 0.11.2, ils suivaient la numérotation de la proposition de 2022
— `CRA-ART11-NOTIF`, `CRA-ART10-SBOM`, `CRA-ART10-LIFECYCLE` et `CRA-ART10-VULN`, dans l'ordre du
tableau ; la mise à jour
réécrit les déclarations enregistrées vers les nouveaux codes, et les entrées du journal d'audit
écrites avant elle gardent les anciens ([décision 0046](../architecture/fr/decisions/0046-compliance-codes-for-1-0.md)).

**Un contrôle est noté par sa catégorie, et par elle seule.** Le titre dit à quelle exigence du
référentiel le contrôle se rapporte ; le score vient de la formule de sa catégorie au §3, la même pour
tous les contrôles de cette catégorie. Deux conséquences à lire littéralement :


- `CRA-ART14-NOTIF` est un score de gestion des vulnérabilités — vulnérabilités critiques ouvertes,
  inscrites au catalogue CISA KEV, en retard et de sévérité élevée. C'est ce dont partirait une
  notification au titre de l'article 14 ; la notification elle-même n'est ni faite ni suivie par
  Vectispire, et l'EPSS n'entre pas dans le score.
- `CRA-ART13-LIFECYCLE`, comme `CRA-ANNEX1-SBOM`, `NIS2-ART21-SUPPLY` et `DORA-ART11-THIRD`, est la
  part des cibles qui portent un SBOM. Les constats de fin de support sont rapportés ailleurs (le
  backlog des problèmes) et n'entrent pas dans ce score.

---

## 3. Catégories d'évaluation et formules de score

Le score de chaque contrôle vient de sa catégorie, l'une de ces sept catégories d'évaluation :

### ① Gestion des Vulnérabilités (`VULNERABILITY_MANAGEMENT`)
Le score initial est de **100 points**, diminué par des pénalités cumulatives :
$$\text{Score} = \max\Big(0,\; 100 - P_{\text{critique}} - P_{\text{kev}} - P_{\text{sla}} - P_{\text{high}}\Big)$$

- **Failles Critiques ouvertes** : $-20\text{ pts}$ par faille (plafonné à $-50\text{ pts}$) :
  $$P_{\text{critique}} = \min(50,\, N_{\text{critique}} \times 20)$$
- **Vulnérabilités CISA KEV (exploitées activement)** : $-15\text{ pts}$ par faille (plafonné à $-30\text{ pts}$) :
  $$P_{\text{kev}} = \min(30,\, N_{\text{kev}} \times 15)$$
- **Dépassement d'échéance SLA (Overdue)** : $-10\text{ pts}$ par faille (plafonné à $-40\text{ pts}$) :
  $$P_{\text{sla}} = \min(40,\, N_{\text{overdue}} \times 10)$$
- **Backlog Sévérité Élevée** : Si $N_{\text{high}} > 5$, déduction forfaitaire de $-10\text{ pts}$.

---

### ② Sécurité de la Chaîne d'Approvisionnement & SBOM (`SUPPLY_CHAIN`)
La part des cibles suivies pour lesquelles une analyse a enregistré un inventaire de composants (un SBOM, produit par Syft) :
$$\text{Score} = \text{round}\left(\frac{N_{\text{cibles avec SBOM actif}}}{N_{\text{total cibles surveillées}}} \times 100\right)$$

---

### ③ Gestion des Secrets & Fuite d'Identifiants (`SECRETS_MANAGEMENT`)
- **0 secret détecté** : $\text{Score} = 100$, Statut = **CONFORME (`COMPLIANT`)**.
- **$\ge 1$ secret en clair** (jeton d'API, clé privée, mot de passe) :
  $$\text{Score} = \max(0,\; 100 - N_{\text{secrets}} \times 25)$$
  **Statut = NON CONFORME (`NON_COMPLIANT`) immédiat.** Tout secret non révoqué casse la conformité.

---

### ④ Pratiques de Développement Sécurisé / SAST (`SECURE_CODING`)
Évalue les anomalies de code source custom détectées par Semgrep :
- Si 0 anomalie SAST : $\text{Score} = 100$.
- Si anomalies présentes :
  $$\text{Score} = \max(20,\; 100 - N_{\text{sast}} \times 5)$$

---

### ⑤ Sécurité de l'Infrastructure-as-Code (`INFRASTRUCTURE_AS_CODE`)
Évalue les mauvaises configurations de déploiement (Terraform, Kubernetes, Dockerfile) :
- Si 0 anomalie IaC : $\text{Score} = 100$.
- Si anomalies présentes :
  $$\text{Score} = \max(30,\; 100 - N_{\text{iac}} \times 10)$$

---

### ⑥ Gouvernance de Sécurité & Politiques de Gate (`GOVERNANCE`)
Mesure le pourcentage de cibles respectant les règles bloquantes du Quality Gate :
$$\text{Score} = \text{round}\left(\frac{N_{\text{cibles passant le Gate}}}{N_{\text{total cibles}}} \times 100\right)$$

---

### ⑦ Traçabilité & Journal d'Audit à Altération Détectable (`AUDIT_AND_LOGGING`)
Vérifie la chaîne d'empreintes SHA-256 du journal d'audit — chaque entrée porte l'empreinte de la précédente, sans clé, si bien qu'une modification ou une suppression sélective casse toutes les empreintes qui suivent (détection d'altération, pas immuabilité : voir 5.1) :
- **Chaîne intacte et validée** : $\text{Score} = 100$, Statut = **CONFORME (`COMPLIANT`)**.
- **Altération ou rupture détectée** : $\text{Score} = 0$, Statut = **NON CONFORME (`NON_COMPLIANT`)**.

---

## 4. Détermination des statuts et agrégation

### Seuils par Contrôle
$$\text{Statut Contrôle} = \begin{cases} 
\text{CONFORME (COMPLIANT)} & \text{si } \text{Score} \ge 90 \\
\text{PARTIEL (PARTIAL)} & \text{si } 60 \le \text{Score} < 90 \\
\text{NON CONFORME (NON\_COMPLIANT)} & \text{si } \text{Score} < 60 
\end{cases}$$

### Sans donnée (`NO_DATA`)
Tant qu'aucune cible n'est observée, chaque contrôle des catégories ① à ⑥ vaut **`NO_DATA`**, score 0 —
pas une mesure, et non un zéro mesuré : chacun est noté sur le parc, et un parc que personne n'a regardé
n'a aucun constat à compter. Le détail dit de quel cas il s'agit : aucune cible n'a jamais été analysée
avec succès, ou aucune n'a d'analyse réussie dans la fenêtre de fraîcheur.

### Ce que « observée » veut dire
Une cible est **observée à partir de sa dernière analyse réussie dans la fenêtre de fraîcheur** (le
réglage `compliance_freshness_days`, 30 par défaut ; 0 désactive la fenêtre, et toute réussite compte,
quel que soit son âge).

- **Une analyse échouée ou encore en cours après cette réussite ne l'efface pas.** Le backlog est celui
  de la dernière réussite — une analyse échouée ne rapproche rien — et la cible reste mesurée dessus.
  Juger sur la seule analyse la plus récente vidait toute la ligne d'une cible dès qu'une analyse
  échouait, alors que ses problèmes ouverts restaient lisibles par tous.
- **La tentative suivante est montrée, pas cachée.** Chaque ligne de la matrice dit sur quelle analyse
  elle est mesurée et, à côté, que la dernière tentative a échoué ou n'est pas terminée
  (`lastSuccessAt`, `lastScanStatus` et `lastScanAt` sur `GET /api/v1/compliance/summary`).
- **Aucune réussite dans la fenêtre, c'est « non observée ».** Chaque référentiel de la ligne de cette
  cible vaut `NO_DATA`, qu'elle n'ait jamais été analysée avec succès ou que sa dernière réussite soit
  trop ancienne : une réussite de l'an dernier ne prouve rien du code tel qu'il est.

La synthèse compte les deux : `observedTargets` est le nombre de cibles analysées avec succès au moins
une fois, `freshTargets` celui des cibles observées — une réussite dans la fenêtre — et
`passingGateTargets` celui des cibles observées dont le backlog tient sous leur politique de porte. La
porte elle-même ne change pas : `POST /gate` refuse toujours un verdict sur une cible dont la dernière
analyse a échoué, et la colonne de la porte dans la matrice le dit toujours. ⑦ lit la chaîne de cette instance et reste
mesuré. Un référentiel dont un contrôle est `NO_DATA` vaut lui-même `NO_DATA`, score 0 : noté sur ⑦
seul, il présenterait la politique de connexion de la plateforme comme la posture du parc. La
déclaration d'applicabilité confronte une déclaration prouvée ici à un `NO_DATA` comme `UNEVIDENCED`,
jamais `CONSISTENT`.

### Plafond de couverture
Quatre catégories sont notées sur l'absence de constats — ① vulnérabilités, ③ secrets, ④ développement
sécurisé et ⑤ IaC — et une cible que personne n'a regardée n'a pas de constat. Dès qu'une partie du parc
est observée, chacun de leurs contrôles, dans chaque référentiel qui en porte un (ISO 27001 A.8.8,
A.5.15, A.8.28 et A.8.9, et les contrôles de mêmes catégories de NIS 2, DORA, PCI DSS, CRA et SOC 2), est
plafonné par la couverture :

- **une cible jamais analysée avec succès** rend le contrôle **`NON_COMPLIANT`** ;
- **une cible dont la dernière analyse réussie est hors de la fenêtre de fraîcheur** le limite à
  **`PARTIAL`** ;
- le score vaut au plus la part des cibles observées, et le détail le dit dans les mêmes mots pour
  chaque contrôle plafonné : *« Assessment covers 1/10 target(s) observed within 30 days — 9 target(s)
  have never been scanned. »*

Un plafond, pas une pénalité : une cible non observée n'est pas évaluée, elle n'est pas moins conforme.
« Observée » signifie que la cible a une analyse réussie dans la fenêtre, non qu'une étape donnée y a produit — le
relevé par étape (`examined_types`) n'est tenu que pour les dépôts et manque à toute analyse qui lui est
antérieure, si bien que compter sur lui lirait les conteneurs et les analyses anciennes comme non
examinés. Les checklists de sécurité mesurent par étape. ② et ⑥ sont des ratios sur toutes les cibles :
une cible jamais analysée y compte déjà contre le score.

### Score Global du Référentiel
$$\text{Score Global} = \text{round}\left(\frac{1}{K} \sum_{i=1}^{K} \text{Score}(\text{Contrôle}_i)\right)$$

### Statut global du référentiel
1. **NON CONFORME (`NON_COMPLIANT`)** : Dès qu'au moins **un contrôle** est non conforme ($N_{\text{non\_compliant}} > 0$) OU si le score global $< 70\%$.
2. **PARTIELLEMENT CONFORME (`PARTIAL`)** : Si aucun contrôle n'est en échec critique mais qu'au moins un contrôle est partiel ($N_{\text{partial}} > 0$) OU si le score global $< 95\%$.
3. **CONFORME (`COMPLIANT`)** : Uniquement si **100% des contrôles sont conformes** ET score global $\ge 95\%$.

---

### Plafonds de plateforme

Certains contrôles reposent sur une capacité de cette instance plutôt que sur le parc. Quand la
capacité est désactivée, le contrôle est plafonné — son score ramené au plafond ci-dessous et son
statut à **`PARTIAL`** au mieux (un contrôle `NON_COMPLIANT` ou `NO_DATA` garde son statut) — et le
détail nomme le réglage à changer. Plusieurs plafonds sur un même contrôle gardent le plus bas.

| État de la plateforme | Plafond | Contrôles plafonnés |
|---|---|---|
| Aucune clé de chiffrement (`ENCRYPTION_KEY` / `ENCRYPTION_KEY_FILE`) : les identifiants que Vectispire conserve ne peuvent pas être chiffrés au repos | 60 | ③ secrets : `NIS2-ART21-CRYPTO`, `ISO-A.5.15`, `DORA-ART13-SECRETS`, `PCI-REQ-6.5`, `SOC2-CC6.6` |
| Aucun miroir d'audit (`vectispire.audit.mirror-path`) : la suppression de la dernière entrée d'audit est indétectable (§5.1) | 70 | ⑦ audit : `DORA-ART16-INCIDENT`, `PCI-REQ-10.2`, `SOC2-CC7.2` |
| Aucun fournisseur d'identité (`VECTISPIRE_OIDC_ISSUER`), et un compte actif doté d'un mot de passe local n'a pas de second facteur TOTP : le nom porté par une entrée d'audit ne vaut que ce mot de passe. Le détail les compte | 65 | ⑦ audit : les trois mêmes contrôles |
| Aucun fournisseur d'identité, et chaque compte actif doté d'un mot de passe local a enrôlé un TOTP : chaque compte le choisit, rien ne l'exige donc du compte suivant ni n'empêche un compte de le retirer | 85 | ⑦ audit : les trois mêmes contrôles |
| Un fournisseur d'identité est configuré et la connexion par mot de passe local reste ouverte à côté (`VECTISPIRE_PASSWORD_LOGIN` différent de `false`) : le second facteur du royaume peut être contourné | 85 | ⑦ audit : les trois mêmes contrôles |
| Approbation à quatre yeux désactivée (`triage_four_eyes_required`) : qui marque une vulnérabilité `fixed` la règle seul, jusqu'à ce qu'une analyse le contredise. Une dérogation exige toujours une seconde personne (§7) | 75 | ⑥ gouvernance : `NIS2-ART21-GOV` |

Le fait que la garde des clés soit externe (Vault Transit) est relevé mais ne plafonne rien.

---

## 5. Paquet de preuves

Vectispire exporte un rapport PDF et un paquet ZIP dont le manifeste et les principaux documents sont
signés avec la clé de l'instance (§8) :

1. **Rapport PDF Exécutif (`/api/v1/compliance/export.pdf`)** :
   - Synthèse de la posture, scores par référentiel, détail des 24 contrôles et plan de remédiation priorisé.
2. **Paquet de preuves (`/api/v1/compliance/evidence-bundle.zip`)** :
   - `manifest.json` & `manifest.json.sig` : le manifeste du paquet et sa signature détachée Cosign (ECDSA P-256).
   - `00_vectispire_public_key.pub` : la clé publique PEM de l'instance, **par commodité seulement**. Une clé portée dans le paquet qu'elle vérifie ne prouve rien sur ce paquet — qui a modifié le paquet remplace aussi la clé. Vérifiez les signatures avec une clé obtenue par un autre canal : `GET /api/v1/crypto/public-key.pub` sur l'instance, ou une copie épinglée avant que ce paquet n'existe.
   - `01_compliance_frameworks.json` : l'évaluation des 24 contrôles, pour les six référentiels (NIS 2, DORA, ISO 27001, PCI-DSS, EU CRA, SOC 2).
   - `02_immutable_audit_log.jsonl` : le journal d'audit, chaque entrée chaînée à la précédente par une empreinte SHA-256 sans clé. Altération détectable plutôt qu'immuable, quoi qu'en dise le nom du fichier (5.1) ; le nom est gardé parce qu'il fait partie de la structure de l'archive.
   - `03_triage_and_exemptions.json` : Registre des décisions de triage et approbations 4-yeux.
   - `04_attestations/` : Attestations in-toto et enveloppes signées DSSE, pour les vingt scans terminés les plus récents que l'appelant peut voir. Le **sujet est le SBOM du scan**, désigné par son SHA-256 — le seul artefact qu'un scan enregistre avec une empreinte (il ne conserve ni le commit ni l'empreinte de l'image, d'où `commitSha` nul). Le **verdict de la barrière** est celui qu'elle a enregistré pour la cible entre ce scan et le suivant, avec la source, la version et la date de la politique ; absent quand aucun pipeline ne l'a demandé. Le type de prédicat est `https://vectispire.dev/attestation/v2`, et chaque compte sous `findings` est en constats, `total` compris — la v1, servie jusqu'à la 0.11 et plus à côté, comptait `total` en problèmes (décision 0043 §6). Les compteurs KEV et secrets sont ceux du scan. Un scan qui ne peut pas être attesté — non terminé, ou sans SBOM — produit un `scan_<id>_not_attested.txt` qui dit pourquoi, au lieu d'une attestation dont le manque serait comblé.
   - `05_openvex_advisory.json` & `.sig` : Avis VEX OpenVEX v0.2.0 et signature Cosign.
   - `06_csaf_2_0_vex.json` & `.sig` : Avis standardisé OASIS CSAF 2.0 et signature Cosign.
   - `07_license_compliance.json` : Inventaire des licences et analyse de risque copyleft.
   - `08_cyclonedx_1_5_vex.json` & `.sig` : SBOM CycloneDX 1.5 enrichi et signature Cosign.
   - `09_gate_verdict_register.json` : chaque réponse rendue par la barrière de mise en production — continuité mensuelle, totaux, et chaque refus en entier.
   - `10_exception_register.json` : acceptations de risque et écartements, avec auteur, justification, approbateur et échéance, les échus signalés.
   - `11_remediation_timeliness.json` : délais de correction face à chaque échéance — part dans l'objectif, médiane, 90e centile, retard en cours, plus ancien élément ouvert.
   - `12_control_coverage.json` : les langages que les règles installées atteignent, et la fenêtre de fraîcheur appliquée à `01` — ce que signifie, et ne signifie pas, un compte de constats à zéro.
   - `13_statement_of_applicability.json` : la déclaration d'applicabilité par référentiel, chaque contrôle confronté à son statut mesuré.
   - `14_compliance_progression.json` : le verdict de chaque référentiel mois par mois, avec le parc qui l'a produit.
   - `15_owasp_top10_coverage.json` : la grille OWASP Top 10:2021 par règle au moment de l'export — l'état de chaque catégorie, ses constats ouverts, pourquoi elle se lit ainsi (`because`, `reason`) et la déclaration de l'organisation à son sujet — le même document que `GET /api/v1/owasp/coverage` sur le parc de l'appelant, sans périmètre.

   Les sections `01` à `08` décrivent ce que contient le parc ; `09` à `13` sont la preuve de
   processus — que les contrôles ont fonctionné sur la période —, `14` dit si ce fonctionnement
   s'est amélioré, et `15` ce que les règles ont pu mesurer de l'OWASP Top 10 à côté de ce qui a été
   déclaré du reste.

   **Une clé d'intégration restreinte à certaines cibles reçoit un paquet plus étroit.** Chaque
   section est construite dans le périmètre de l'appelant ; pour une telle clé, la synthèse des
   licences (`07`) et la grille OWASP (`15`) ne couvrent que ses cibles, et les deux sections qui décrivent tout le parc et ne
   peuvent pas être restreintes — la piste d'audit (`02`) et la progression de conformité (`14`) —
   sont omises. Le manifeste (version 1.5) les liste sous `withheld`, chacune avec sa raison, et
   `totalAuditLogEntries` vaut alors `null` plutôt qu'un nombre d'entrées que l'archive ne contient
   pas. Une session ou une clé d'export non restreinte reçoit le paquet entier.

### 5.1 Ce que la piste d'audit prouve, et ce qu'elle ne prouve pas

Un paquet de preuves est lu par quelqu'un qui va signer quelque chose sur sa foi : les limites de
la chaîne d'audit ont donc leur place ici, et pas seulement dans le code source.

**Ce que la chaîne prouve.** Chaque entrée porte l'empreinte de la précédente sur ses propres
champs, séparés par des octets NUL et avec l'horodatage canonisé à la milliseconde. Modifier une
ligne passée casse toutes les empreintes qui suivent : une modification **sélective** est donc
détectable — c'est la menace réaliste quand la ligne intéressante est une parmi des milliers.

**Ce qu'elle ne prouve pas.** La chaîne ne rend pas le journal immuable : qui peut écrire dans la
table peut recalculer toutes les empreintes à partir de la ligne modifiée, et le résultat se
vérifie parfaitement. En particulier, **la suppression d'une entrée dont personne ne descend est
indétectable** — la dernière écrite, ou la pointe d'une branche concurrente. Rien ne pointe vers
elle, donc rien ne manque une fois qu'elle a disparu. C'est l'entrée qu'un attaquant supprime, et
c'est énoncé franchement ici parce qu'un évaluateur qui le découvre seul a raison de dévaluer le
reste du rapport.

Cette concession est délibérée et sa raison mérite d'être dite : exiger une chaîne strictement
linéaire faisait bifurquer deux instances écrivant dans le même instant, et un journal parfaitement
honnête se déclarait rompu. Une fausse alerte dans un contrôle d'intégrité est pire qu'inutile —
on apprend à l'ignorer, et elle couvre ensuite les vraies. Les écritures concurrentes ne font plus
bifurquer la chaîne — chaque écriture d'audit prend d'abord le verrou `t_audit_chain_head` (V66) —
mais cela ordonne les écrivains ; cela ne rend pas une suppression visible. Qui peut supprimer la
dernière ligne peut aussi faire reculer la tête, et rien dans la base ne se souvient que la ligne a
existé.

**Ce qui le ferme.** Le **miroir d'audit** (`vectispire.audit.mirror-path`) : une seconde copie,
ajoutée hors de la base, une ligne NDJSON par entrée. `/api/v1/audit-log/verify` compare les deux
et signale `missingFromTable` — les entrées que le miroir détient et que la table n'a plus, ce qui
*est* le cas de la feuille supprimée. Le miroir ne rend pas la copie infalsifiable ; il oblige à
faire la modification **deux fois, dans deux médias, avec deux jeux de permissions**, et un
collecteur de journaux l'expédie normalement hors de la machine en quelques secondes, hors de
portée de qui détient la base.

Un système de points de contrôle en base ne s'y substituerait pas. Qui peut écrire dans la table
d'audit peut réécrire une table de points de contrôle de façon cohérente : cela déplacerait le
problème d'un cran tout en ayant l'air d'une preuve.

**Le rapport dit laquelle des deux vous avez.** Sans miroir configuré, les contrôles
`AUDIT_AND_LOGGING` (`DORA-ART16-INCIDENT`, `PCI-REQ-10.2`, `SOC2-CC7.2`) sont plafonnés à
**PARTIAL** (score 70 au plus) quoi que dise la chaîne, avec la raison ci-dessus en détail du
contrôle ; la politique de connexion les plafonne davantage (§4, *Plafonds de plateforme*). Une pastille verte sur un contrôle
d'audit dont le cas de suppression est ouvert est exactement le genre de conclusion que ce
document existe pour ne pas produire.

---

## 6. Import et export VEX (OpenVEX, CSAF 2.0, CycloneDX VEX)

### Import
`POST /api/v1/vex/ingest`, ou **Importer VEX** sur `/compliance`, lit un document amont **OpenVEX**
ou **CycloneDX VEX** (le format est détecté ; la version déclarée d'un document CycloneDX n'est pas
inspectée, si bien que 1.5 et 1.6 sont acceptés l'un comme l'autre). **CSAF est exporté, pas
importé.** Un document qu'aucun format ne sait lire est refusé avec la raison, jamais accepté par un
succès vide.

Chaque déclaration `not_affected` s'applique aux problèmes ouverts portant cet identifiant de
vulnérabilité **que la personne qui importe peut voir**. Un import est une décision de triage prise
par la personne qui le dépose : la décision est enregistrée à son nom, l'auteur du document passe dans
le commentaire, **le principe des quatre yeux s'applique exactement comme dans l'interface** (un
appelant qui ne peut pas approuver laisse les problèmes en attente d'approbation), et une entrée
d'audit consigne l'import. Le rôle de gouverneur de la plateforme ne peut pas importer.

### Export
- **OpenVEX** : `GET /api/v1/vex/scans/{scanId}/openvex.json`, `GET /api/v1/vex/aggregate.json`.
- **OASIS CSAF 2.0** : `GET /api/v1/csaf/scans/{scanId}/csaf.json` (par scan),
  `GET /api/v1/csaf/aggregate.json` (le parc que voit l'appelant).
- **CycloneDX 1.5 avec VEX lié au BOM** : `GET /api/v1/cyclonedx/scans/{scanId}/cyclonedx-vex.json`,
  `GET /api/v1/cyclonedx/projects/{projectId}/cyclonedx-vex.json`, `GET /api/v1/cyclonedx/aggregate.json`.

Chaque format, par scan, par projet et agrégé, lit le triage d'un problème par une seule table
(`VexDisposition`, [décision 0041](../architecture/fr/decisions/0041-will-not-fix-is-not-not-affected.md)),
si bien que le même problème fait la même déclaration dans chaque document signé :

| Triage | CycloneDX `analysis` | OpenVEX | CSAF `product_status` |
|---|---|---|---|
| `under_review`, `pending_approval` | `in_triage` | `under_investigation` | `under_investigation` |
| `affected` | `exploitable` | `affected` | `known_affected` |
| `will_not_fix` | `exploitable`, réponse `will_not_fix` | `affected`, `action_statement` « Will not fix: … » | `known_affected`, remédiation `no_fix_planned` |
| `not_affected` avec une justification | `not_affected` + son écriture CycloneDX | `not_affected` + la justification | `known_not_affected` + la justification comme flag |
| `not_affected` sans justification (lignes anciennes ou importées) | `in_triage` | `under_investigation` | `under_investigation` |
| `fixed`, ou le problème résolu | `resolved` | `fixed` | `fixed` |

**Un risque accepté s'exporte comme une exposition**, sans correction prévue : aucune des
justifications VEX n'est vraie d'un produit exposé, et un client lit une déclaration VEX comme la parole du
fournisseur sur son produit. **Une justification n'est jamais inventée** : une ligne
`not_affected` sans justification n'est l'affirmation de personne et part comme en cours
d'investigation. CycloneDX reçoit son propre vocabulaire de justification (`code_not_present`,
`code_not_reachable`, `requires_environment`, `protected_by_mitigating_control`).

---

## 7. Approbation des dérogations à quatre yeux

Les dérogations et acceptations de risque — la partie de DORA (art. 9/13), NIS 2 et ISO 27001 (A.8.8)
que ce circuit concerne — exigent **toujours** deux personnes : `not_affected` et `will_not_fix`
attendent une seconde personne quel que soit le demandeur, approbateur compris, et quels que soient les
réglages. `triage_four_eyes_required` (activé par défaut) ne régit que `fixed` : activé, le `fixed` d'un
développeur attend un approbateur ; désactivé, toute personne autorisée à trier le règle.

1. **Rôle `SECURITY_CHAMPION`** :
   - Délégué sécurité au sein des équipes de développement (`administrative = false`, `globalSecurityScope = false`).
   - Habilité à valider et approuver les dérogations techniques (`canApproveTriage = true`).

   - Les rôles en dessous : `DEVELOPER` trie et n'approuve rien, chacune de ses décisions qui règlent attend donc ;
     `USER` lit et n'écrit que les checklists de projet — un compte qui ne fait que lire ne dépose aucune demande.

2. **Statut `PENDING_APPROVAL` (En attente d'approbation)** :
      - Toute demande d'un statut qui règle le problème — `not_affected` (une levée), `will_not_fix` (un risque accepté, qui exige une date de réexamen et ne porte aucune justification VEX) ou `fixed` — formulée par quelqu'un qui ne peut pas approuver bascule automatiquement en `PENDING_APPROVAL` ; une dérogation y bascule même quand un approbateur la pose. De même pour toute décision venue du webhook d'un traqueur, quel que soit le réglage : un traqueur n'est pas un approbateur.
   - **Tant que la demande n'est pas approuvée, la Gate de déploiement CI/CD reste bloquante** (`isSettled() == false`), et les documents VEX déclarent le problème en cours d'investigation.
   - La demande garde le statut qu'elle demande (`triageRequestedStatus`), et une approbation accorde **ce** statut ou est refusée (409 `triage-approval-differs`) : un risque accepté ne peut pas être approuvé comme une levée. Un approbateur en désaccord refuse la demande et décide sous son propre nom.

3. **Demandeur ≠ Approbateur** :
   - L'approbation est refusée lorsque le compte approbateur est celui enregistré comme ayant demandé la dérogation. Sans cela le contrôle est une barrière de rôle et non un contrôle à quatre yeux, et un évaluateur lisant littéralement DORA art. 9 ou NIS 2 art. 21 a raison de le rejeter.

4. **Double Validation & Piste d'Audit** :
   - L'approbation par un `SECURITY_CHAMPION`, `CISO` ou `ADMIN` consigne une entrée d'audit avec l'origine `"approval"`.

5. **Ce qu'un champion sécurité peut approuver** (`four_eyes_champion_approves`, Réglages › Triage, réservé au gouverneur de la plateforme) :
   - `any_request` — la valeur par défaut, conservée par une mise à niveau : un champion approuve toute demande sauf la sienne. Une organisation sans RSSI n'est jamais bloquée, et deux champions peuvent approuver les dérogations l'un de l'autre.
   - `developers_only` : un champion n'approuve qu'une demande dont le demandeur détient le rôle développeur (`DEVELOPER`). Une demande déposée par un champion, un RSSI ou un administrateur attend alors un **RSSI ou un administrateur** — l'approbation entre pairs champions est fermée. L'approbation est refusée par un **409 `approver-out-of-scope`**, rien n'est enregistré ; l'écran des approbations en attente le dit à la place du bouton.
   - `developers_endorsed` — **développeur → champion → RSSI ou administrateur** : comme `developers_only`, et l'approbation par un champion d'une **dérogation** d'un développeur (`not_affected`, `will_not_fix`) ne fait que la **viser**. La demande reste en attente, l'historique consigne une entrée d'origine `endorsement` nommant le champion (de `pending_approval` à `pending_approval`), et un RSSI ou un administrateur l'accorde — ou l'accorde sans visa. Un second visa est refusé par un **409 `exception-already-endorsed`**. Le `fixed` d'un développeur reste tranché par le champion (la prochaine analyse contredit une correction qui n'en était pas une), et **les règles de triage permanentes ne sont approuvées que par un RSSI ou un administrateur** : une règle est une dérogation accordée d'avance pour toutes les vulnérabilités qu'elle rencontrera. L'écran des approbations en attente propose **Viser** au lieu d'**Approuver**, nomme l'auteur du visa et dit quand une demande est déjà visée.
   - **Un demandeur inconnu est refusé à un champion** (fermé par défaut) : une demande dont l'historique ne nomme personne, un compte supprimé depuis, le webhook d'un traqueur (`JIRA_webhook`…) — aucun compte n'atteste qu'un développeur a demandé.
   - **Le rôle du demandeur est celui qu'il détient au moment de l'approbation**, non celui du dépôt de la demande : rien n'enregistrait ce dernier, et toute demande plus ancienne serait donc inconnue ; un développeur promu depuis est refusé (la lecture la plus étroite), et un champion redevenu développeur depuis l'a été par un administrateur — qui aurait pu approuver la demande lui-même, et dont le geste figure au journal d'audit.
   - La règle vaut de la même façon pour les demandes en attente sur une vulnérabilité (`not_affected`, `will_not_fix`, `fixed`) et pour les règles de triage permanentes qui attendent leur seconde personne, y compris quand `triage_four_eyes_required` est désactivé.
   - Elle ne limite que les approbations. Un champion peut toujours **refuser** une demande, et règle toujours un `fixed` de sa propre décision, comme tout rôle qui approuve — pour `fixed` la portée est une question de cohérence, le contrôle porte sur les dérogations.
   - Une valeur enregistrée que le catalogue ne propose pas est lue comme `developers_endorsed`, la plus étroite.
   - Le passage à `developers_only` ou à `developers_endorsed` est refusé tant qu'aucun compte administrateur ou RSSI n'est actif — et tant que l'une de ces valeurs s'applique, **le dernier administrateur ou RSSI actif ne peut être ni rétrogradé, ni désactivé, ni supprimé**, depuis les écrans des comptes, par une demande de compte ou par l'annuaire SCIM : **409 `last-senior-approver`**, rien n'est écrit. Donnez d'abord le rôle à un autre compte, ou remettez la portée à `any_request`. Avec un seul, les dérogations de cette personne n'ont personne au-dessus pour les approuver : elle demande à un champion ou à un développeur de déposer la demande.

---

## 8. Signature Cryptographique des Preuves (Cosign & DSSE)

Vectispire signe les documents qu'il produit — SBOM, VEX, CSAF, paquets de preuves — avec une clé compatible Cosign, pour qu'un lecteur vérifie qu'ils viennent de cette instance sans altération. C'est une signature de documents, pas un niveau de build SLSA : la provenance des releases de Vectispire lui-même est une autre question, décrite dans le guide d'installation sous *Vérifier une release*.

- **Paire de clés de signature** : ECDSA P-256 (courbe `secp256r1`) avec condensé SHA-256.
- **Export Clé Publique** : `GET /api/v1/crypto/public-key.pub` (téléchargeable publiquement pour audit).
- **Enveloppes DSSE** : Attestations in-toto empaquetées en Dead Simple Signing Envelope (DSSE, signées sur l'encodage de pré-authentification de la spécification) (`application/vnd.in-toto+json`).
- **Signatures Détachées Cosign** : Les documents VEX et SBOM du paquet de preuves sont accompagnés de leur signature `.sig`.
- **Vérification CLI** :
  ```bash
  cosign verify-blob --key vectispire-signing-key.pub --insecure-ignore-tlog=true \
    --signature manifest.json.sig manifest.json
  ```
  `--insecure-ignore-tlog=true` est nécessaire : Vectispire signe avec sa propre clé et ne publie rien dans le journal de transparence Rekor, que cosign consulte sinon d'abord — sans ce drapeau, il répond *signature not found in transparency log* pour un document correctement signé. Le contrôle qui compte, la signature contre la clé publiée, est bien fait : un fichier modifié est refusé.

---

## 9. Comparateur Différentiel SBOM (SBOM Drift & Diff Viewer)

Le comparateur de versions de SBOM (`SbomDiffService`, `SbomDiffController`) compare les composants enregistrés par deux scans :

- **Endpoints API** :
  - `GET /api/v1/sbom/diff?fromScanId={id1}&toScanId={id2}` : différence entre deux scans quelconques.
  - `GET /api/v1/sbom/diff/latest?repoId={id}` : Comparatif automatique entre les deux derniers scans d'une cible.
- **Indicateurs calculés** :
  - **Composants ajoutés / supprimés** : Nouveaux packages introduits ou retirés de la release.
  - **Changements de versions & de licences** : Détection des migrations et des dérives de licences open-source (ex: passage silencieux en GPL/AGPL).
  - **Balance nette des CVEs** : vulnérabilités nouvellement introduites face aux vulnérabilités résolues.

---

## 10. Indicateur de Dette de Sécurité & Actions à Fort Impact (*High-Impact Fixes*)

Le module d'optimisation de la remédiation (`SecurityDebtService`, `SecurityDebtController`) estime l'effort que représente le backlog ouvert et classe les montées de version de dépendances selon ce qu'elles referment par heure d'effort :

- **Endpoints API** :
  - `GET /api/v1/remediation/debt` : Synthèse globale du temps estimé en heures et jours-hommes (J/H).
  - `GET /api/v1/remediation/high-impact-fixes` : Classement des actions prioritaires par score de levier.
- **Barème d'effort estimé** — chaque type de finding compté porte une estimation, et la somme des postes fait le total :
  - Patch mineur de dépendance : ~0.8h à 1.5h
  - Rotation de secret et révocation : 2.0h
  - Refactoring de code source (SAST et qualité) : 2.5h
  - Misconfiguration IaC : 1.0h
  - Conflit de licence (remplacer la dépendance, ou obtenir une dérogation) : 3.0h
  - Composant en fin de support (une migration, pas une édition) : 4.0h

  Les findings de revue par IA sont exclus du rapport dans son ensemble — du décompte des
  anomalies comme de l'estimation. Leur sévérité est produite par un modèle local lisant un
  dépôt potentiellement hostile : les chiffrer permettrait à un dépôt de gonfler sa propre
  estimation de remédiation.
- **Score de levier** :
  $$\text{Levier} = \frac{N_{\text{CVEs résolues}} \times 2.0 + N_{\text{Critiques}} \times 3.0 + N_{\text{Élevées}} \times 1.5}{\text{Effort Estimé (h)}}$$
  Classe en tête les montées de version qui referment le plus de vulnérabilités, pondérées par sévérité, par heure estimée. Les chiffres d'effort sont des estimations calibrées, pas des mesures.

