//! The wire side of the domain's `checklists::measurement`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::checklists::measurement`.

use vectispire_kernel::wire_enum;

wire_enum! {
    /// Why a measurement has no data — declared in Java's order, which is the headline's: the first of the
    /// reasons met names the line.
    pub enum NoDataReason {
        NoRepository => "no_repository",
        NeverExamined => "never_examined",
        ForgeIntegrationDisabled => "forge_integration_disabled",
        ForgeUnlinked => "forge_unlinked",
        ForgeUnreadable => "forge_unreadable",
        StepAbsent => "step_absent",
        PluginUnsigned => "plugin_unsigned",
        PluginSignatureUnverified => "plugin_signature_unverified",
        PluginRegistryAuthenticationRequired => "plugin_registry_authentication_required",
        LanguageNotAnalysed => "language_not_analysed",
        ExaminationUnrecorded => "examination_unrecorded",
        LanguagesUnrecorded => "languages_unrecorded",
        InventoryAbsent => "inventory_absent",
        VersionUnrecorded => "version_unrecorded",
        PackagesUnrecorded => "packages_unrecorded",
        PackagesNotKept => "packages_not_kept",
        ScopeMatchesNothing => "scope_matches_nothing",
        ReviewIncomplete => "review_incomplete",
        NoChangeMerged => "no_change_merged",
        Stale => "stale",
        NotApplicableAnywhere => "not_applicable_anywhere",
        SuiteNotFound => "suite_not_found",
        NoTestRan => "no_test_ran",
    }
}
