//! The wire side of the domain's `exports::disposition`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::exports::disposition`.

use vectispire_kernel::text::java_trim;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// OpenVEX's justifications, which CSAF's flag labels repeat word for word. **The wire name is the
    /// specification's label**: it leaves the building on every advisory.
    pub enum VexJustification {
        ComponentNotPresent => "component_not_present",
        VulnerableCodeNotPresent => "vulnerable_code_not_present",
        VulnerableCodeNotInExecutePath => "vulnerable_code_not_in_execute_path",
        VulnerableCodeCannotBeControlledByAdversary => "vulnerable_code_cannot_be_controlled_by_adversary",
        InlineMitigationsAlreadyExist => "inline_mitigations_already_exist",
    }
}

impl VexJustification {
    /// Java's `fromWireName`: absent when blank, trimmed and lower-cased otherwise, unknown words absent.
    #[must_use]
    pub fn lenient(value: Option<&str>) -> Option<Self> {
        let value = value?;
        if vectispire_kernel::text::java_strip(value).is_empty() {
            return None;
        }
        Self::from_wire(&java_trim(value).to_lowercase())
    }

    /// CycloneDX's own word for it — the pairs CycloneDX publishes for converting between the two
    /// vocabularies; CycloneDX's schema accepts only its own.
    #[must_use]
    pub const fn cyclonedx(self) -> &'static str {
        match self {
            Self::ComponentNotPresent | Self::VulnerableCodeNotPresent => "code_not_present",
            Self::VulnerableCodeNotInExecutePath => "code_not_reachable",
            Self::VulnerableCodeCannotBeControlledByAdversary => "requires_environment",
            Self::InlineMitigationsAlreadyExist => "protected_by_mitigating_control",
        }
    }
}
