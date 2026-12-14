//! The wire side of the domain's `compliance::framework`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::compliance::framework`.

use serde::Deserialize;
use serde::Serialize;
use std::borrow::Cow;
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

/// A requirement of a framework, as the summary sends it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ComplianceControl {
    pub id: Cow<'static, str>,
    pub name: Cow<'static, str>,
    pub requirement: Cow<'static, str>,
    pub category: Category,
}

impl Framework {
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
    pub fn title(self) -> &'static str {
        match self {
            Self::Nis2 => "NIS 2 Directive",
            Self::Iso27001 => "ISO/IEC 27001:2022",
            Self::EuCra => "Cyber Resilience Act (EU CRA)",
            Self::Dora => "DORA",
            Self::PciDss => "PCI-DSS v4.0",
            Self::Soc2 => "SOC 2",
        }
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
