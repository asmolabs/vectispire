import { DatePipe } from '@angular/common';
import { Component, computed, inject, signal, ChangeDetectionStrategy } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { ButtonModule } from '@openng/optimus-ui/button';
import { CardModule } from '@openng/optimus-ui/card';
import { InputTextModule } from '@openng/optimus-ui/inputtext';
import { MessageModule } from '@openng/optimus-ui/message';
import { SelectModule } from '@openng/optimus-ui/select';
import { TableModule } from '@openng/optimus-ui/table';
import { TagModule } from '@openng/optimus-ui/tag';
import { AuditApi } from '../../core/api/audit.api';
import type { AuditEntry, AuditVerification } from '../../core/api.models';

/** Operation types, in words — keys rather than text, resolved at render time so a language
 *  switch relabels them. Open table: an unknown type is shown raw rather than hidden —
 *  the log must show what it holds, not what somebody expected it to hold. */
const OPERATION_KEYS: Record<string, string> = {
    // One line per `AuditOperation`, in its order — `AuditOperationLabelsTest` (vectispire-core)
    // fails on one missing here or in either dictionary.
    LOGIN_SUCCESS: 'audit_log.operations.login_success',
    LOGIN_FAILURE: 'audit_log.operations.login_failure',
    LOGIN_BLOCKED: 'audit_log.operations.login_blocked',
    PASSWORD_CHANGED: 'audit_log.operations.password_changed',
    USER_CREATED: 'audit_log.operations.user_created',
    USER_UPDATED: 'audit_log.operations.user_updated',
    USER_PASSWORD_RESET: 'audit_log.operations.user_password_reset',
    USER_DELETED: 'audit_log.operations.user_deleted',
    ACCOUNT_REQUEST_FILED: 'audit_log.operations.account_request_filed',
    ACCOUNT_REQUEST_APPROVED: 'audit_log.operations.account_request_approved',
    ACCOUNT_REQUEST_REJECTED: 'audit_log.operations.account_request_rejected',
    API_KEY_CREATED: 'audit_log.operations.api_key_created',
    API_KEY_DELETED: 'audit_log.operations.api_key_deleted',
    SETTING_UPDATED: 'audit_log.operations.setting_updated',
    ISSUE_TRIAGED: 'audit_log.operations.issue_triaged',
    SCAN_TRIGGERED: 'audit_log.operations.scan_triggered',
    AI_REVIEW_REQUESTED: 'audit_log.operations.ai_review_requested',
    REPORT_EXPORTED: 'audit_log.operations.report_exported',
    TICKET_CREATED: 'audit_log.operations.ticket_created',
    TICKET_LINKED: 'audit_log.operations.ticket_linked',
    TICKET_CLOSED: 'audit_log.operations.ticket_closed',
    TICKET_SYNCED: 'audit_log.operations.ticket_synced',
    TRIAGE_CONTRADICTED_BY_TRACKER: 'audit_log.operations.triage_contradicted_by_tracker',
    GATE_POLICY_UPDATED: 'audit_log.operations.gate_policy_updated',
    CONTROL_DECLARED: 'audit_log.operations.control_declared',
    CERTIFIED_SCOPE_CHANGED: 'audit_log.operations.certified_scope_changed',
    THREAT_INTEL_SYNCED: 'audit_log.operations.threat_intel_synced',
    TEAM_UPDATED: 'audit_log.operations.team_updated',
    TEAM_ACCESS_CHANGED: 'audit_log.operations.team_access_changed',
    // Decision 0023. A creation and a deletion are recorded under the `_UPDATED` of their kind,
    // as for teams; a filing or a move under its own, because it changes who sees a repository.
    SOLUTION_UPDATED: 'audit_log.operations.solution_updated',
    PROJECT_UPDATED: 'audit_log.operations.project_updated',
    PROJECT_REPOSITORIES_CHANGED: 'audit_log.operations.project_repositories_changed',
    PROJECT_CONTAINERS_CHANGED: 'audit_log.operations.project_containers_changed',
    ACCESS_DENIED: 'audit_log.operations.access_denied',
    AGENT_CREDENTIAL_SENT: 'audit_log.operations.agent_credential_sent',
    SCAN_ATTEMPTS_REPAIRED: 'audit_log.operations.scan_attempts_repaired',
    AGENT_RESULT_SUBMITTED: 'audit_log.operations.agent_result_submitted',
    AGENT_SCAN_FAILED: 'audit_log.operations.agent_scan_failed',
    AGENT_RESULT_REFUSED: 'audit_log.operations.agent_result_refused',
    AGENT_SIGNING_KEY_PINNED: 'audit_log.operations.agent_signing_key_pinned',
    AGENT_SEALING_KEY_ACCEPTED: 'audit_log.operations.agent_sealing_key_accepted',
    AGENT_SEALING_KEY_REFUSED: 'audit_log.operations.agent_sealing_key_refused',
    AGENT_SEALING_KEY_RESET: 'audit_log.operations.agent_sealing_key_reset',
    BADGE_PUBLISHED: 'audit_log.operations.badge_published',
    RULE_SET_UPLOADED: 'audit_log.operations.rule_set_uploaded',
    RULE_SET_ACTIVATED: 'audit_log.operations.rule_set_activated',
    RULE_SET_DEACTIVATED: 'audit_log.operations.rule_set_deactivated',
    AGENT_CREATED: 'audit_log.operations.agent_created',
    AGENT_UPDATED: 'audit_log.operations.agent_updated',
    AGENT_DELETED: 'audit_log.operations.agent_deleted',
    POSTURE_DIGEST_SENT: 'audit_log.operations.posture_digest_sent',
    PLUGIN_REGISTERED: 'audit_log.operations.plugin_registered',
    PLUGIN_UPDATED: 'audit_log.operations.plugin_updated',
    PLUGIN_ENABLED_CHANGED: 'audit_log.operations.plugin_enabled_changed',
    PLUGIN_ACTIVATED: 'audit_log.operations.plugin_activated',
    PLUGIN_DEACTIVATED: 'audit_log.operations.plugin_deactivated',
    PLUGIN_SIGNATURE_WAIVED: 'audit_log.operations.plugin_signature_waived',
    PLUGIN_SIGNATURE_WAIVER_REVOKED: 'audit_log.operations.plugin_signature_waiver_revoked',
    SARIF_SOURCE_CHANGED: 'audit_log.operations.sarif_source_changed',
    SARIF_IMPORTED: 'audit_log.operations.sarif_imported',
    SARIF_IMPORT_REFUSED: 'audit_log.operations.sarif_import_refused',
    COVERAGE_IMPORTED: 'audit_log.operations.coverage_imported',
    TEST_REPORT_IMPORTED: 'audit_log.operations.test_report_imported',
    BUILD_SBOM_IMPORTED: 'audit_log.operations.build_sbom_imported',
    REPORT_IMPORT_REFUSED: 'audit_log.operations.report_import_refused',
    CHECKLIST_TEMPLATE_IMPORTED: 'audit_log.operations.checklist_template_imported',
    CHECKLIST_TEMPLATE_LAYOUT_CONFIRMED: 'audit_log.operations.checklist_template_layout_confirmed',
    CHECKLIST_TEMPLATE_ITEMS_PAIRED: 'audit_log.operations.checklist_template_items_paired',
    CHECKLIST_TEMPLATE_EVIDENCE_SET: 'audit_log.operations.checklist_template_evidence_set',
    CHECKLIST_TEMPLATE_RULES_BOUND: 'audit_log.operations.checklist_template_rules_bound',
    CHECKLIST_TEMPLATE_DERIVED: 'audit_log.operations.checklist_template_derived',
    CHECKLIST_TEMPLATE_PUBLISHED: 'audit_log.operations.checklist_template_published',
    CHECKLIST_TEMPLATE_RETIRED: 'audit_log.operations.checklist_template_retired',
    CHECKLIST_OPENED: 'audit_log.operations.checklist_opened',
    CHECKLIST_MOVED_TO_VERSION: 'audit_log.operations.checklist_moved_to_version',
    CHECKLIST_ANSWERED: 'audit_log.operations.checklist_answered',
    CHECKLIST_EVIDENCE_ADDED: 'audit_log.operations.checklist_evidence_added',
    CHECKLIST_EVIDENCE_WITHDRAWN: 'audit_log.operations.checklist_evidence_withdrawn',
    CHECKLIST_SUBMITTED: 'audit_log.operations.checklist_submitted',
    CHECKLIST_RETURNED: 'audit_log.operations.checklist_returned',
    CHECKLIST_SIGNED_OFF: 'audit_log.operations.checklist_signed_off',
    CHECKLIST_SIGN_OFF_REFUSED: 'audit_log.operations.checklist_sign_off_refused',
    CHECKLIST_REOPENED: 'audit_log.operations.checklist_reopened',
    CHECKLIST_EXPORTED: 'audit_log.operations.checklist_exported',
    PROJECT_EXPORTED: 'audit_log.operations.project_exported',
    SCAN_EVIDENCE_EXPORTED: 'audit_log.operations.scan_evidence_exported',
    REPORT_PLUGIN_REGISTERED: 'audit_log.operations.report_plugin_registered',
    REPORT_PLUGIN_UPDATED: 'audit_log.operations.report_plugin_updated',
    REPORT_PLUGIN_APPROVED: 'audit_log.operations.report_plugin_approved',
    REPORT_PLUGIN_ENABLED_CHANGED: 'audit_log.operations.report_plugin_enabled_changed',
    REPORT_PLUGIN_ACTIVATED: 'audit_log.operations.report_plugin_activated',
    REPORT_PLUGIN_DEACTIVATED: 'audit_log.operations.report_plugin_deactivated',
    REPORT_PLUGIN_WITHDRAWN: 'audit_log.operations.report_plugin_withdrawn',
    FORGE_CONNECTION_CHANGED: 'audit_log.operations.forge_connection_changed',
    FORGE_CONNECTION_REFUSED: 'audit_log.operations.forge_connection_refused',
    FORGE_DISCOVERY_REQUESTED: 'audit_log.operations.forge_discovery_requested',
    FORGE_IMPORT_APPLIED: 'audit_log.operations.forge_import_applied',
    REPORT_REQUESTED: 'audit_log.operations.report_requested',
    REPORT_PRODUCED: 'audit_log.operations.report_produced',
    REPORT_FAILED: 'audit_log.operations.report_failed',
    REPORT_REFUSED: 'audit_log.operations.report_refused',
    REPORT_DOWNLOADED: 'audit_log.operations.report_downloaded',
    INTEGRATION_TOKEN_EXPIRING: 'audit_log.operations.integration_token_expiring',
    INTEGRATION_TOKEN_STOPPED: 'audit_log.operations.integration_token_stopped',
    INTEGRATION_TOKEN_RESTORED: 'audit_log.operations.integration_token_restored',
    CHECKLIST_CONTACT_CHANGED: 'audit_log.operations.checklist_contact_changed',
    CHECKLIST_REMINDER_SENT: 'audit_log.operations.checklist_reminder_sent',
    INTEGRATION_ENABLED_CHANGED: 'audit_log.operations.integration_enabled_changed',
    TRIAGE_RULE_PROPOSED: 'audit_log.operations.triage_rule_proposed',
    TRIAGE_RULE_APPROVED: 'audit_log.operations.triage_rule_approved',
    TRIAGE_RULE_REFUSED: 'audit_log.operations.triage_rule_refused',
    TRIAGE_RULE_RETIRED: 'audit_log.operations.triage_rule_retired',
    TRIAGE_RULE_REVOKED: 'audit_log.operations.triage_rule_revoked',
    TRIAGE_RULE_LAPSED: 'audit_log.operations.triage_rule_lapsed',
    TRIAGE_RULE_APPLIED: 'audit_log.operations.triage_rule_applied',
    // Named by no `AuditOperation`: kept so that an entry recorded under one still reads.
    LOGIN: 'audit_log.operations.login',
    LOGOUT: 'audit_log.operations.logout',
    TRIAGE: 'audit_log.operations.triage',
    POLICY_UPDATED: 'audit_log.operations.policy_updated'
};

const PAGE_SIZE = 50;

import { I18nService } from '../../core/i18n/i18n.service';
import { TranslatePipe } from '../../core/i18n/translate.pipe';
import { LatestRequest } from '@/app/core/latest-request';
import { messageOf } from '@/app/core/api-error';
import { SearchBound, SearchBoundHint } from '@/app/shared/search-bound';

@Component({
    selector: 'app-audit-log',
    imports: [
        SearchBound,
        SearchBoundHint,
        DatePipe,
        FormsModule,
        ButtonModule,
        CardModule,
        InputTextModule,
        MessageModule,
        SelectModule,
        TableModule,
        TagModule,
        TranslatePipe
    ],
    changeDetection: ChangeDetectionStrategy.Eager,
    templateUrl: './audit-log.html'
})
export class AuditLog {
    private readonly page = new LatestRequest();

    private readonly auditApi = inject(AuditApi);
    private readonly i18n = inject(I18nService);

    readonly entries = signal<AuditEntry[]>([]);
    readonly total = signal(0);
    readonly offset = signal(0);
    readonly loading = signal(true);
    readonly verifying = signal(true);
    readonly verification = signal<AuditVerification | null>(null);
    readonly error = signal<string | null>(null);
    private readonly operationTypes = signal<string[]>([]);
    readonly operationOptions = computed(() => {
        this.i18n.translations();
        return this.operationTypes().map((type) => ({ label: this.operationLabel(type), value: type }));
    });

    filters: { operationType: string | null; userId: string; search: string } = {
        operationType: null,
        userId: '',
        search: ''
    };

    constructor() {
        this.reload();

        this.auditApi.verifyAuditChain().subscribe({
            next: (result) => {
                this.verification.set(result);
                this.verifying.set(false);
            },
            error: (response: unknown) => {
                this.verifying.set(false);
                // Distinct from a broken chain: not knowing is not knowing that it is broken,
                // and showing "broken" on a network failure would be a lie.
                this.error.set(messageOf(response, this.i18n.t('audit_log.error_verify')));
            }
        });

        this.auditApi.auditOperationTypes().subscribe({
            // Checked, not trusted: read inside a computed the template renders, a value that is
            // not a list broke the whole screen — the log included — instead of just the filter.
            next: (types) => this.operationTypes.set(Array.isArray(types) ? types : []),
            // Left silent on purpose: the list only fills the operation filter, and the log, its
            // search and its other filters work the same without it.
            error: () => this.operationTypes.set([])
        });
    }

    /**
     * Each entry with its operation in words, worked out per page or language rather than per row on
     * every pass; `t` reads the bundle's signal, so a switch recomputes them.
     */
    readonly rows = computed(() =>
        this.entries().map((entry) => ({ ...entry, operation: this.operationLabel(entry.operationType) }))
    );

    /** The last entry shown, for the page's range and its "next" button. */
    readonly shownTo = computed(() => Math.min(this.offset() + this.entries().length, this.total()));

    private operationLabel(type: string | null): string {
        if (!type) return '—';
        const key = OPERATION_KEYS[type];
        return key ? this.i18n.t(key) : type;
    }

    search(): void {
        this.offset.set(0);
        this.reload();
    }

    previous(): void {
        this.offset.set(Math.max(0, this.offset() - PAGE_SIZE));
        this.reload();
    }

    next(): void {
        this.offset.set(this.offset() + PAGE_SIZE);
        this.reload();
    }

    private reload(): void {
        this.loading.set(true);
        // Called on every keystroke of the search box: latest wins, or answers land out of order.
        this.page.run(
            this.auditApi.auditLog({
                operation_type: this.filters.operationType ?? undefined,
                user_id: this.filters.userId.trim() || undefined,
                search: this.filters.search.trim() || undefined,
                limit: PAGE_SIZE,
                offset: this.offset()
            }),
            {
                next: (page) => {
                    this.entries.set(page.items);
                    this.total.set(page.total);
                    this.loading.set(false);
                },
                error: (response: unknown) => {
                    this.error.set(messageOf(response, this.i18n.t('audit_log.error_load')));
                    this.loading.set(false);
                }
            }
        );
    }
}
