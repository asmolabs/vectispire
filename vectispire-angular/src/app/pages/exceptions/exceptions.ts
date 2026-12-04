import { DatePipe } from '@angular/common';
import { Component, computed, inject, signal, ChangeDetectionStrategy } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { ButtonModule } from '@openng/optimus-ui/button';
import { DialogModule } from '@openng/optimus-ui/dialog';
import { InputTextModule } from '@openng/optimus-ui/inputtext';
import { MessageModule } from '@openng/optimus-ui/message';
import { TagModule } from '@openng/optimus-ui/tag';
import { messageOf } from '@/app/core/api-error';
import { IssuesApi } from '@/app/core/api/issues.api';
import { I18nService } from '@/app/core/i18n/i18n.service';
import { SessionStore } from '@/app/core/session.store';
import { TranslatePipe } from '@/app/core/i18n/translate.pipe';
import type { ExceptionEntry, ExceptionsRegister, ReviewOutcome, RuleException } from '@/app/core/api.models';
import { findingTypeLabel } from '@/app/shared/finding-types';
import { triageRuleStateLabel, triageRuleStateTone } from '@/app/shared/triage-rule-state';
import { RuleScopes } from '../triage-rules/rule-scopes';
import { SeverityLabelPipe, severityTone } from '@/app/shared/severity';
import { triageStatusLabel } from '@/app/shared/triage-status';

/** The decisions that are an exemption in force once granted. */
const GRANTED_DECISIONS: readonly string[] = ['not_affected', 'will_not_fix'];

/**
 * What somebody decided not to fix, and on what conditions.
 *
 * **This is the question an assessor asks first and no dashboard answers.** Every other screen
 * describes what the estate contains; this one describes what has been waived — and a green
 * backlog means two opposite things depending on which of the two produced it.
 *
 * **Two numbers carry the screen, and they are not the acceptances in force.** The lapsed ones —
 * granted for a period, the period has passed, nobody reopened them — and the never-reviewed. The
 * second is the one that did not exist: an acceptance confirmed every quarter and an acceptance
 * nobody has opened since January read identically.
 *
 * Reviewing is reserved to the security lead, as granting is. Confirming is the action that counts
 * and changes nothing: it is what turns "nobody looked" into a dated fact.
 */
@Component({
    selector: 'zs-exceptions',
    imports: [
        DatePipe,
        FormsModule,
        RouterLink,
        ButtonModule,
        DialogModule,
        InputTextModule,
        MessageModule,
        TagModule,
        TranslatePipe,
        SeverityLabelPipe
    ],
    providers: [RuleScopes],
    changeDetection: ChangeDetectionStrategy.Eager,
    templateUrl: './exceptions.html'
})
export class Exceptions {
    private readonly issuesApi = inject(IssuesApi);
    private readonly session = inject(SessionStore);
    private readonly i18n = inject(I18nService);
    private readonly scopes = inject(RuleScopes);

    readonly register = signal<ExceptionsRegister | null>(null);
    readonly error = signal<string | null>(null);
    readonly busy = signal(false);

    /**
     * The rows already loaded, accumulated page by page.
     *
     * <p><b>The counters are derived from them rather than taken from the server.</b> The server
     * counts what it returned on *this* page; showing "23 acceptances in force" above a page of two
     * would be a number describing neither the page nor the register. These describe what the
     * reader has in front of them, and the "load more" button says there are more.
     */
    readonly loaded = signal<ExceptionEntry[]>([]);

    /**
     * Both settled exemptions: an argument that the product is not exposed, and a risk accepted —
     * exposed, known, dated (decision 0041). Counting only the first made every acceptance vanish
     * from the figure the assessor reads first, while its row stood in the table below.
     */
    readonly granted = computed(
        () => this.loaded().filter((entry) => GRANTED_DECISIONS.includes(entry.decision)).length
    );
    readonly awaiting = computed(() => this.loaded().filter((entry) => entry.decision === 'pending_approval').length);
    readonly lapsed = computed(() => this.loaded().filter((entry) => entry.lapsed).length);
    readonly neverReviewed = computed(() => this.loaded().filter((entry) => entry.last_reviewed_at === null).length);

    /**
     * There are rows left to ask for.
     *
     * <p><b>A cursor can arrive with an empty page, and that is intended.</b> Visibility is applied
     * after the read: a whole window can belong to other people only. Hiding the button because the
     * page is empty would make the restricted reader stop just before their own rows.
     */
    readonly hasMore = computed(() => this.register()?.next_cursor != null);

    /** The figures' colours, worked out when the counts move rather than by a method per binding. */
    readonly tones = computed(() => ({
        awaiting: alarming(this.awaiting(), 'warn'),
        lapsed: alarming(this.lapsed(), 'danger'),
        lapsedRail: rail(this.lapsed(), 'danger'),
        neverReviewed: alarming(this.neverReviewed(), 'warn'),
        neverReviewedRail: rail(this.neverReviewed(), 'warn')
    }));

    /**
     * Each loaded row with its colour and its words worked out once — per page loaded or language,
     * not per binding on every pass. `t` reads the bundle's signal, so a switch recomputes them.
     */
    readonly rows = computed(() =>
        this.loaded().map((entry) => ({
            ...entry,
            tone: severityTone(entry.severity),
            decisionText: this.decisionLabel(entry),
            requestedText: this.requestedLabel(entry)
        }))
    );

    /**
     * The standing rules (decision 0050 §4): one exception each, with many issues under it, read from the
     * register's first page — the only one that carries them. A page read with a cursor leaves them as they
     * were rather than emptying them.
     */
    readonly rules = signal<RuleException[]>([]);

    readonly ruleRows = computed(() =>
        this.rules().map((rule) => ({
            rule,
            stateLabel: triageRuleStateLabel(this.i18n, rule.state),
            tone: triageRuleStateTone(rule.state),
            typeLabel: findingTypeLabel(this.i18n, rule.finding_type),
            decisionText: triageStatusLabel(this.i18n, rule.decision),
            scopeText: this.scopes.describe(rule.repository_id, rule.project_id)
        }))
    );

    /**
     * La ligne en cours de revue, et ce que le formulaire porte. Signals, so that `incomplete` can be
     * a computed: a plain field written by the form would leave it reading the value it first saw.
     */
    readonly reviewing = signal<ExceptionEntry | null>(null);
    readonly outcome = signal<ReviewOutcome>('CONFIRMED');
    readonly comment = signal('');
    readonly newExpiry = signal('');

    readonly canReview = computed(() => this.session.isSecurityLead());

    constructor() {
        this.load();
    }

    load(): void {
        this.fetch(null);
    }

    more(): void {
        const cursor = this.register()?.next_cursor;
        if (cursor) {
            this.fetch(cursor);
        }
    }

    private fetch(cursor: string | null): void {
        this.issuesApi.exceptionsRegister(200, cursor).subscribe({
            next: (data) => {
                this.register.set(data);
                this.loaded.update((rows) => (cursor ? [...rows, ...data.entries] : data.entries));
                if (!cursor) this.showRules(data);
            },
            error: (failure) => this.error.set(messageOf(failure, this.i18n.t('exceptions.load_failed')))
        });
    }

    /** The scopes are named only when there is a rule to name them for: no read on a register without one. */
    private showRules(data: ExceptionsRegister): void {
        const rules = data.rules ?? [];
        this.rules.set(rules);
        if (rules.length > 0) this.scopes.load();
    }

    openReview(entry: ExceptionEntry): void {
        this.outcome.set('CONFIRMED');
        this.comment.set('');
        this.newExpiry.set('');
        this.error.set(null);
        this.reviewing.set(entry);
    }

    /**
     * Extending with no date is refused by the server; the button is disabled here too.
     *
     * Letting the request go in order to show its error would work, and would make an error message
     * carry what a disabled button says without noise.
     */
    readonly submittable = computed(() => !this.busy());

    readonly incomplete = computed(() => this.outcome() === 'EXTENDED' && !this.newExpiry());

    submitReview(): void {
        const entry = this.reviewing();
        // Enter in a field submits the form whatever the button shows: the same checks, one at a time.
        if (!entry || this.incomplete() || this.busy()) {
            return;
        }
        const outcome = this.outcome();
        this.busy.set(true);
        this.error.set(null);

        this.issuesApi
            .reviewException(
                entry.issue_id,
                outcome,
                this.comment().trim() || null,
                outcome === 'EXTENDED' ? new Date(this.newExpiry()).toISOString() : null
            )
            .subscribe({
                next: (data) => {
                    // **Read again from the beginning rather than merged.** A revocation removes
                    // the row from the register: merging it into what is already loaded would leave
                    // in place an exception that is no longer one, which this register must never
                    // do.
                    this.register.set(data);
                    this.loaded.set(data.entries);
                    this.showRules(data);
                    this.reviewing.set(null);
                    this.busy.set(false);
                },
                error: (failure) => {
                    this.error.set(messageOf(failure, this.i18n.t('exceptions.review_failed')));
                    this.busy.set(false);
                }
            });
    }

    /**
     * What was granted, in words. "Granted" alone read the same for "not affected" and for "will
     * not fix", which are opposite claims about the product: one says it is not exposed, the
     * other that it is and the team knows.
     */
    private decisionLabel(entry: ExceptionEntry): string {
        return triageStatusLabel(this.i18n, entry.decision);
    }

    /** What a request awaiting approval asks for — an acceptance, a clearance or a fix, which looked
     *  alike here while the queue kept only `pending_approval` (decision 0041). */
    private requestedLabel(entry: ExceptionEntry): string {
        return this.i18n.t('exceptions.requested', {
            status: triageStatusLabel(this.i18n, entry.requested_status ?? '')
        });
    }
}

/**
 * The colour follows the meaning, not the metric.
 *
 * <p><b>"0 lapsed" in red was good news painted as an alarm.</b> A table where good news is red
 * teaches people to ignore red, and it is then the red that matters that becomes invisible —
 * the same reasoning as the coverage banner, applied to a number rather than to a warning.
 */
function alarming(count: number, tone: 'danger' | 'warn'): string {
    if (count === 0) {
        return 'text-emerald-700';
    }
    return tone === 'danger' ? 'text-red-700' : 'text-orange-700';
}

/** The card's border goes with the alarm, for the same reason. */
function rail(count: number, tone: 'danger' | 'warn'): string {
    if (count === 0) {
        return 'border-emerald-500';
    }
    return tone === 'danger' ? 'border-red-500' : 'border-orange-400';
}
