//! The frameworks and their controls — vectispire-common's `ComplianceFramework` and
//! `ComplianceControl`. Every sentence here reaches a client through `GET /api/v1/compliance/summary`
//! and `GET /api/v1/compliance/frameworks/{framework}`, CI/CD contracts: they are Java's, character for
//! character (proven by the JVM, `parity/Compliance.java`).

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use vectispire_kernel::text::java_trim;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// A framework, by its constant's name as Jackson writes it. Declaration order is the order the
    /// summary lists them in.
    pub enum Framework {
        Nis2 => "NIS_2",
        Iso27001 => "ISO_27001",
        EuCra => "EU_CRA",
        Dora => "DORA",
        PciDss => "PCI_DSS",
        Soc2 => "SOC_2",
    }
}

wire_enum! {
    /// What a control measures, which decides how it is scored.
    pub enum Category {
        VulnerabilityManagement => "VULNERABILITY_MANAGEMENT",
        SupplyChain => "SUPPLY_CHAIN",
        SecretsManagement => "SECRETS_MANAGEMENT",
        SecureCoding => "SECURE_CODING",
        InfrastructureAsCode => "INFRASTRUCTURE_AS_CODE",
        Governance => "GOVERNANCE",
        AuditAndLogging => "AUDIT_AND_LOGGING",
    }
}

/// A requirement of a framework, as the summary sends it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ComplianceControl {
    pub id: Cow<'static, str>,
    pub name: Cow<'static, str>,
    pub requirement: Cow<'static, str>,
    pub category: Category,
}

const fn control(
    id: &'static str,
    name: &'static str,
    requirement: &'static str,
    category: Category,
) -> ComplianceControl {
    ComplianceControl {
        id: Cow::Borrowed(id),
        name: Cow::Borrowed(name),
        requirement: Cow::Borrowed(requirement),
        category,
    }
}

use Category::{
    AuditAndLogging, Governance, InfrastructureAsCode, SecretsManagement, SecureCoding,
    SupplyChain, VulnerabilityManagement,
};

static NIS_2: [ComplianceControl; 4] = [
    control(
        "NIS2-ART21-VULN",
        "Vulnerability Handling & Remediation",
        "All known vulnerabilities must be tracked with strict SLAs and zero unmitigated critical CVEs.",
        VulnerabilityManagement,
    ),
    control(
        "NIS2-ART21-SUPPLY",
        "Supply Chain Security & Software Bill of Materials",
        "Every software component and container image must maintain an active SBOM (Software Bill of Materials).",
        SupplyChain,
    ),
    control(
        "NIS2-ART21-CRYPTO",
        "Cryptography & Secrets Management",
        "No plaintext credentials or hardcoded cryptographic keys in source code repositories.",
        SecretsManagement,
    ),
    control(
        "NIS2-ART21-GOV",
        "Security Governance & Gate Enforcement",
        "Deployment gates must enforce blocking security policies across all release artifacts.",
        Governance,
    ),
];

static ISO_27001: [ComplianceControl; 4] = [
    control(
        "ISO-A.8.8",
        "Management of Technical Vulnerabilities",
        "Information about technical vulnerabilities must be obtained in a timely manner and evaluated.",
        VulnerabilityManagement,
    ),
    control(
        "ISO-A.8.28",
        "Secure Coding Practices",
        "Secure coding principles must be applied to software development through automated SAST analysis.",
        SecureCoding,
    ),
    control(
        "ISO-A.8.9",
        "Configuration & Infrastructure-as-Code Security",
        "Security configurations in deployment manifests and infrastructure must be continuously validated.",
        InfrastructureAsCode,
    ),
    control(
        "ISO-A.5.15",
        "Access Control & Secrets Protection",
        "Credentials, private keys, and API tokens must be strictly protected and never leaked in code.",
        SecretsManagement,
    ),
];

static EU_CRA: [ComplianceControl; 4] = [
    control(
        "CRA-ART14-NOTIF",
        "Actively Exploited Vulnerabilities — Art. 14(1) (CISA KEV)",
        "Open critical, CISA KEV-listed and overdue vulnerabilities are counted: the starting point of an Article 14 notification, applicable since 11 September 2026. The notification itself is neither made nor tracked here.",
        VulnerabilityManagement,
    ),
    control(
        "CRA-ANNEX1-SBOM",
        "Machine-Readable SBOM — Annex I, Part II (1)",
        "All distributed software and container images must provide an active, machine-readable SBOM.",
        SupplyChain,
    ),
    control(
        "CRA-ART13-LIFECYCLE",
        "Third-Party Components & Support Period — Art. 13(5), 13(8)",
        "Third-party packages and base images must be monitored for active security support and end-of-life status.",
        SupplyChain,
    ),
    control(
        "CRA-ANNEX1-VULN",
        "Vulnerability Handling & Security Updates — Annex I, Part II (2); Art. 13(8)",
        "Zero unmitigated critical vulnerabilities and automated security patch availability.",
        VulnerabilityManagement,
    ),
];

static DORA: [ComplianceControl; 4] = [
    control(
        "DORA-ART09-ICT",
        "ICT Risk Management & Continuous Testing",
        "Continuous automated vulnerability assessment must be conducted on all digital assets.",
        VulnerabilityManagement,
    ),
    control(
        "DORA-ART11-THIRD",
        "Third-Party ICT Risk & Dependency Governance",
        "External dependencies must be inventoried and monitored for critical vulnerabilities and end-of-life.",
        SupplyChain,
    ),
    control(
        "DORA-ART13-SECRETS",
        "Access Control & Secret Leakage Prevention",
        "System authentication tokens and deployment keys must not be exposed in code or build pipelines.",
        SecretsManagement,
    ),
    control(
        "DORA-ART16-INCIDENT",
        "Audit Trail & Evidence Retention",
        "Security scans, findings, and triage decisions must maintain a tamper-evident audit trail.",
        AuditAndLogging,
    ),
];

static PCI_DSS: [ComplianceControl; 4] = [
    control(
        "PCI-REQ-6.3",
        "Security in Software Development",
        "Software development lifecycle must include automated scanning for vulnerabilities and common flaws.",
        SecureCoding,
    ),
    control(
        "PCI-REQ-6.4",
        "Public Vulnerability Remediation",
        "High-risk and critical vulnerabilities must be resolved within established compliance windows.",
        VulnerabilityManagement,
    ),
    control(
        "PCI-REQ-6.5",
        "Protection against Software Flaws & Secrets",
        "Custom software must be free of exposed secrets and injection flaws prior to production release.",
        SecretsManagement,
    ),
    control(
        "PCI-REQ-10.2",
        "Audit Log Implementation",
        "Automated audit trails must record security-relevant events and access modifications.",
        AuditAndLogging,
    ),
];

static SOC_2: [ComplianceControl; 4] = [
    control(
        "SOC2-CC6.8",
        "Preventing Unauthorized Changes & Malicious Code",
        "Software development lifecycle must enforce automated code quality, SAST analysis, and deployment gate policies.",
        SecureCoding,
    ),
    control(
        "SOC2-CC7.1",
        "Vulnerability Assessment & Threat Detection",
        "Continuous vulnerability scanning and remediation must be enforced with zero unmitigated critical CVEs.",
        VulnerabilityManagement,
    ),
    control(
        "SOC2-CC6.6",
        "Logical Access & Secrets Management",
        "Credentials, encryption keys, and authentication tokens must not be exposed in source repositories.",
        SecretsManagement,
    ),
    control(
        "SOC2-CC7.2",
        "Security Incident Monitoring & Audit Logging",
        "A tamper-evident audit trail, verified by its hash chain, must record sign-ins, decisions and configuration changes.",
        AuditAndLogging,
    ),
];

/// A path segment naming no framework — Java's sentence, the value quoted as it came.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "Unknown framework \"{0}\". Expected one of: NIS_2, ISO_27001, EU_CRA, DORA, PCI_DSS, SOC_2."
)]
pub struct UnknownFramework(pub String);

impl Framework {
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Nis2 => "NIS 2 Directive",
            Self::Iso27001 => "ISO/IEC 27001:2022",
            Self::EuCra => "Cyber Resilience Act (EU CRA)",
            Self::Dora => "DORA",
            Self::PciDss => "PCI-DSS v4.0",
            Self::Soc2 => "SOC 2",
        }
    }

    /// `getDescription()` — what the executive report prints under the title.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Nis2 => "EU 2022/2555 — Cybersecurity Risk-Management & Supply Chain Security",
            Self::Iso27001 => "Information Security Management Systems — Annex A Controls",
            Self::EuCra => {
                "EU Cyber Resilience Act — Mandatory Cybersecurity Requirements for Digital Products"
            }
            Self::Dora => {
                "EU 2022/2554 — Digital Operational Resilience Act for Financial Entities"
            }
            Self::PciDss => "Payment Card Industry Data Security Standard",
            Self::Soc2 => {
                "AICPA Trust Services Criteria — Security, Availability & Confidentiality"
            }
        }
    }

    #[must_use]
    pub fn controls(self) -> &'static [ComplianceControl] {
        match self {
            Self::Nis2 => &NIS_2,
            Self::Iso27001 => &ISO_27001,
            Self::EuCra => &EU_CRA,
            Self::Dora => &DORA,
            Self::PciDss => &PCI_DSS,
            Self::Soc2 => &SOC_2,
        }
    }

    /// `ComplianceFramework.fromIdentifier`: `ISO-27001`, `iso_27001` and `NIS2` all name one —
    /// `String.trim`, upper-cased by the root locale (`ı` reads `I`), hyphens and underscores dropped.
    ///
    /// # Errors
    /// The value names no framework.
    pub fn from_identifier(value: &str) -> Result<Self, UnknownFramework> {
        let squeeze = |text: &str| -> String {
            java_trim(text)
                .to_uppercase()
                .chars()
                .filter(|c| !matches!(c, '-' | '_'))
                .collect()
        };
        let wanted = squeeze(value);
        Self::ALL
            .iter()
            .copied()
            .find(|framework| squeeze(framework.wire_name()) == wanted)
            .ok_or_else(|| UnknownFramework(value.to_owned()))
    }
}
