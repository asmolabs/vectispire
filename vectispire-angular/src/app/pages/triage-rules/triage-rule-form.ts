import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { ButtonModule } from '@openng/optimus-ui/button';
import { InputTextModule } from '@openng/optimus-ui/inputtext';
import { MessageModule } from '@openng/optimus-ui/message';
import { SelectModule } from '@openng/optimus-ui/select';
import { TextareaModule } from '@openng/optimus-ui/textarea';
import { messageOf } from '@/app/core/api-error';
import { TriageRulesApi } from '@/app/core/api/triage-rules.api';
import type { TriageRuleProposal } from '@/app/core/api.models';
import { I18nService } from '@/app/core/i18n/i18n.service';
import { TranslatePipe } from '@/app/core/i18n/translate.pipe';
import { SessionStore } from '@/app/core/session.store';
import { findingTypeOptions, isToolProvenance } from '@/app/shared/finding-types';
import { triageStatusLabel } from '@/app/shared/triage-status';
import { RuleScopes } from './rule-scopes';
import { RULE_STATUSES, VEX_JUSTIFICATION_KEYS } from './rule-words';

/** Decision 0050 §2 and §5, as `TriageRuleTerms` bounds them. */
export const MAX_REVIEW_DAYS = 365;
export const MAX_SECRET_REVIEW_DAYS = 90;

/**
 * Whether a glob names a directory: a segment with no wildcard followed by another segment — `src/test/**`,
 * `**∕fixtures/*.json` — as `PathGlob.namesADirectory` reads it. `**`, `*`, `**∕*.json` and `**∕config.json`
 * name none. What a secret rule must carry (§5.2): one glob must not settle every leak of the scope.
 */
export function namesADirectory(glob: string): boolean {
    const segments = glob
        .trim()
        .split('/')
        .filter((segment) => segment.length > 0);
    return segments.slice(0, -1).some((segment) => !segment.includes('*') && !segment.includes('?'));
}

/** `yyyy-MM-dd` of the local day `days` from today — what a date input's `min` and `max` read. */
function dayFromToday(days: number, today: Date = new Date()): string {
    const day = new Date(today.getFullYear(), today.getMonth(), today.getDate() + days);
    const pad = (value: number) => String(value).padStart(2, '0');
    return `${day.getFullYear()}-${pad(day.getMonth() + 1)}-${pad(day.getDate())}`;
}

/** A positive id from a query parameter, or nothing — a garbled one would be a 400 for a bad link. */
function idOf(value: string | null): number | null {
    if (value === null || !/^\d+$/.test(value)) return null;
    const id = Number(value);
    return id > 0 ? id : null;
}

/**
 * Proposing a standing triage rule (decision 0050 §2–§3).
 *
 * **Prefilled from the URL**, which is how the backlog hands over what it is narrowed to — type, exact
 * identifier, repository or project — so the class of findings a person is looking at becomes the rule's
 * match without being typed again. The path is the person's to write: the backlog cannot narrow by one.
 *
 * **The server is the authority**; the form checks only what is cheap and certain — the secret rule's exact
 * identifier and directory (§5), a tool key where the type needs one, the review date's bound — so the common
 * mistakes are said before the click, and anything else is the server's sentence, shown as it is.
 *
 * Whether the rule is active at once or waits for a second person is the server's to decide (the four-eyes
 * setting, the proposer's role, a secret rule always waiting); the rule's page says which once it is saved.
 */
@Component({
    selector: 'app-triage-rule-form',
    imports: [
        FormsModule,
        RouterLink,
        ButtonModule,
        InputTextModule,
        MessageModule,
        SelectModule,
        TextareaModule,
        TranslatePipe
    ],
    providers: [RuleScopes],
    changeDetection: ChangeDetectionStrategy.Eager,
    templateUrl: './triage-rule-form.html'
})
export class TriageRuleForm {
    private readonly api = inject(TriageRulesApi);
    private readonly i18n = inject(I18nService);
    private readonly router = inject(Router);
    private readonly session = inject(SessionStore);
    readonly scopes = inject(RuleScopes);

    /** The governor and the auditor are refused the write: the form tells them rather than failing on save. */
    readonly canPropose = this.session.canCauseEffects;

    readonly type = signal<string | null>(null);
    readonly identifier = signal('');
    readonly path = signal('');
    readonly tool = signal('');
    readonly scopeKind = signal<'repository' | 'project'>('repository');
    readonly repositoryId = signal<number | null>(null);
    readonly projectId = signal<number | null>(null);
    readonly status = signal<string | null>(null);
    readonly justification = signal<string | null>(null);
    readonly comment = signal('');
    readonly reviewDate = signal('');

    readonly busy = signal(false);
    readonly error = signal<string | null>(null);

    readonly types = computed(() => {
        this.i18n.translations();
        return findingTypeOptions(this.i18n);
    });
    readonly statuses = computed(() => {
        this.i18n.translations();
        return RULE_STATUSES.map((value) => ({ value, label: triageStatusLabel(this.i18n, value) }));
    });
    readonly justifications = computed(() => {
        this.i18n.translations();
        return Object.entries(VEX_JUSTIFICATION_KEYS).map(([value, key]) => ({ value, label: this.i18n.t(key) }));
    });
    readonly scopeKinds = computed(() => {
        this.i18n.translations();
        return [
            { value: 'repository', label: this.i18n.t('triage_rules.form.scope_repository') },
            { value: 'project', label: this.i18n.t('triage_rules.form.scope_project') }
        ];
    });

    readonly secret = computed(() => this.type() === 'secret');
    readonly needsTool = computed(() => isToolProvenance(this.type()));
    readonly maxDays = computed(() => (this.secret() ? MAX_SECRET_REVIEW_DAYS : MAX_REVIEW_DAYS));
    readonly minDate = dayFromToday(1);
    readonly maxDate = computed(() => dayFromToday(this.maxDays()));

    /** What the form can already tell is wrong, each in a sentence beside its field. */
    readonly problems = computed(() => {
        const path = this.path().trim();
        const date = this.reviewDate();
        return {
            secretIdentifier: this.secret() && !this.identifier().trim(),
            secretPath: this.secret() && path.length > 0 && !namesADirectory(path),
            // The date input's own bounds are advisory: a typed date past them still reaches the model.
            reviewTooFar: date.length > 0 && date > this.maxDate(),
            reviewPast: date.length > 0 && date < this.minDate
        };
    });

    readonly complete = computed(() => {
        const problems = this.problems();
        const scoped = this.scopeKind() === 'repository' ? this.repositoryId() !== null : this.projectId() !== null;
        return (
            this.type() !== null &&
            this.path().trim().length > 0 &&
            (!this.needsTool() || this.tool().trim().length > 0) &&
            scoped &&
            this.status() !== null &&
            (this.status() !== 'not_affected' || this.justification() !== null) &&
            this.comment().trim().length > 0 &&
            this.reviewDate().length > 0 &&
            !Object.values(problems).some(Boolean)
        );
    });

    constructor() {
        this.scopes.load();
        const params = inject(ActivatedRoute).snapshot.queryParamMap;
        const type = params.get('type');
        if (type && this.types().some((option) => option.value === type)) this.type.set(type);
        this.identifier.set(params.get('identifier')?.trim() ?? '');
        this.path.set(params.get('path')?.trim() ?? '');
        this.tool.set(params.get('tool')?.trim() ?? '');
        const projectId = idOf(params.get('project_id'));
        const repositoryId = idOf(params.get('repository_id'));
        // One scope only, as the server takes it: the narrower one wins when a link carries both.
        if (repositoryId !== null) {
            this.repositoryId.set(repositoryId);
        } else if (projectId !== null) {
            this.scopeKind.set('project');
            this.projectId.set(projectId);
        }
    }

    /** `will_not_fix` carries no VEX justification (decision 0041): one chosen before is dropped, not sent. */
    chooseStatus(status: string | null): void {
        this.status.set(status);
        if (status !== 'not_affected') this.justification.set(null);
    }

    submit(): void {
        if (!this.complete() || this.busy()) return;
        const proposal: TriageRuleProposal = {
            type: this.type()!,
            path: this.path().trim(),
            status: this.status()!,
            comment: this.comment().trim(),
            // Local midnight of the chosen day, which is inside the bound the server counts from now.
            expiresAt: new Date(`${this.reviewDate()}T00:00:00`).toISOString()
        };
        const identifier = this.identifier().trim();
        if (identifier) proposal.identifier = identifier;
        if (this.needsTool()) proposal.tool = this.tool().trim();
        const justification = this.justification();
        if (this.status() === 'not_affected' && justification) proposal.justification = justification;
        if (this.scopeKind() === 'repository') proposal.repositoryId = this.repositoryId()!;
        else proposal.projectId = this.projectId()!;

        this.busy.set(true);
        this.error.set(null);
        this.api.propose(proposal).subscribe({
            next: (rule) => {
                this.busy.set(false);
                void this.router.navigate(['/triage-rules', rule.id]);
            },
            error: (failure) => {
                this.busy.set(false);
                this.error.set(messageOf(failure, this.i18n.t('triage_rules.form.failed')));
            }
        });
    }
}
