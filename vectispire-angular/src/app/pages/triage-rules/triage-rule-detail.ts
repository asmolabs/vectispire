import { DatePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, computed, inject, input, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Params, RouterLink } from '@angular/router';
import { Observable } from 'rxjs';
import { ButtonModule } from '@openng/optimus-ui/button';
import { CardModule } from '@openng/optimus-ui/card';
import { DialogModule } from '@openng/optimus-ui/dialog';
import { MessageModule } from '@openng/optimus-ui/message';
import { TagModule } from '@openng/optimus-ui/tag';
import { TextareaModule } from '@openng/optimus-ui/textarea';
import { messageOf } from '@/app/core/api-error';
import { TriageRulesApi } from '@/app/core/api/triage-rules.api';
import type { TriageRule, TriageRuleMatches } from '@/app/core/api.models';
import { I18nService } from '@/app/core/i18n/i18n.service';
import { TranslatePipe } from '@/app/core/i18n/translate.pipe';
import { SessionStore } from '@/app/core/session.store';
import { SeverityLabelPipe, severityTone } from '@/app/shared/severity';
import { RuleScopes } from './rule-scopes';
import { ruleInWords } from './rule-words';

/** The three gestures that end a rule, each with an optional reason. Approval takes none. */
export type EndingGesture = 'refuse' | 'retire' | 'revoke';

/**
 * One standing triage rule: its terms, who proposed, approved and ended it, the existing issues it would
 * have matched, and the gestures that apply to it — **shown only to whom they apply**, as the server
 * decides them:
 *
 * - **approve** a waiting rule: a role that approves triage, never its proposer (the server also refuses an
 *   approver the proposer administered recently — that one it alone can tell, and its 409 is shown);
 * - **refuse** a waiting rule: an approver, or its proposer withdrawing it;
 * - **retire** an active rule, **revoke** an active or retired one: any account that may write.
 *
 * The two ending verbs are opposite in their effect on the issues already settled, and the dialog says
 * which before the click: revoking sends every one of them back to review now, retiring leaves them decided
 * until their review date (decision 0050 §6, settled 2026-12-04).
 *
 * **The matches are a list to read, never a decision.** A rule applies only to the issues a scan creates
 * after it; settling the ones that already exist is a person's bulk triage, under their own name — hence the
 * link to the backlog narrowed alike, and no button here that would settle them.
 */
@Component({
    selector: 'app-triage-rule-detail',
    imports: [
        DatePipe,
        FormsModule,
        RouterLink,
        ButtonModule,
        CardModule,
        DialogModule,
        MessageModule,
        TagModule,
        TextareaModule,
        TranslatePipe,
        SeverityLabelPipe
    ],
    providers: [RuleScopes],
    changeDetection: ChangeDetectionStrategy.Eager,
    templateUrl: './triage-rule-detail.html'
})
export class TriageRuleDetail {
    private readonly api = inject(TriageRulesApi);
    private readonly i18n = inject(I18nService);
    private readonly scopes = inject(RuleScopes);
    private readonly session = inject(SessionStore);

    readonly id = input.required<string>();
    readonly rule = signal<TriageRule | null>(null);
    readonly matches = signal<TriageRuleMatches | null>(null);
    readonly error = signal<string | null>(null);
    readonly matchesError = signal<string | null>(null);

    readonly gesture = signal<EndingGesture | null>(null);
    readonly reason = signal('');
    readonly busy = signal(false);
    readonly gestureError = signal<string | null>(null);

    readonly view = computed(() => {
        const rule = this.rule();
        return rule ? ruleInWords(this.i18n, this.scopes, rule) : null;
    });

    /** The current account wrote this rule; the server compares the same name, case and spaces aside. */
    private readonly proposer = computed(() => {
        const rule = this.rule();
        const me = this.session.user()?.username;
        return !!rule && !!me && rule.proposedBy.trim().toLowerCase() === me.trim().toLowerCase();
    });

    /** Which gestures this reader is offered on this rule, in this state. */
    readonly gestures = computed(() => {
        const rule = this.rule();
        const writes = this.session.canCauseEffects();
        const approves = this.session.canApproveTriage();
        const pending = rule?.state === 'pending_approval';
        return {
            approve: writes && approves && pending && !this.proposer(),
            refuse: writes && pending && (approves || this.proposer()),
            /** A proposer turning down their own rule withdraws it: the same route, said as what it is. */
            withdraw: this.proposer() && !approves,
            retire: writes && rule?.state === 'active',
            revoke: writes && (rule?.state === 'active' || rule?.state === 'retired')
        };
    });

    readonly matchRows = computed(() =>
        (this.matches()?.issues ?? []).map((issue) => ({ issue, tone: severityTone(issue.severity) }))
    );

    /**
     * The backlog narrowed as closely as it can be to what the rule matches: open, under review, the type,
     * the exact identifier, the scope. **The backlog cannot narrow by path or by tool**, so it may list more
     * than the rule would match — the page says so beside the link, and the list above it is the exact one.
     */
    readonly backlogParams = computed<Params>(() => {
        const rule = this.rule();
        if (!rule) return {};
        const params: Params = { state: 'open', triage_status: 'under_review', type: rule.findingType };
        if (rule.identifier) params['identifier'] = rule.identifier;
        if (rule.repositoryId != null) params['repository_id'] = String(rule.repositoryId);
        if (rule.projectId != null) params['project_id'] = String(rule.projectId);
        return params;
    });

    /** The backlog's list is wider than the rule's whenever the rule narrows by something it cannot. */
    readonly backlogIsWider = computed(() => {
        const rule = this.rule();
        return !!rule && (rule.pathGlob !== '**' || rule.tool !== null);
    });

    constructor() {
        this.scopes.load();
        // The input is bound after construction; a microtask reads it once it is there, as the issue page does.
        queueMicrotask(() => this.load());
    }

    private load(): void {
        const id = Number(this.id());
        this.api.rule(id).subscribe({
            next: (rule) => this.rule.set(rule),
            error: (failure) => this.error.set(messageOf(failure, this.i18n.t('triage_rules.detail_load_failed')))
        });
        this.loadMatches(id);
    }

    private loadMatches(id: number): void {
        this.matchesError.set(null);
        this.api.matches(id).subscribe({
            next: (matches) => this.matches.set(matches),
            error: (failure) => this.matchesError.set(messageOf(failure, this.i18n.t('triage_rules.matches_failed')))
        });
    }

    approve(): void {
        const rule = this.rule();
        if (!rule || this.busy()) return;
        this.run(this.api.approve(rule.id));
    }

    open(gesture: EndingGesture): void {
        this.reason.set('');
        this.gestureError.set(null);
        this.gesture.set(gesture);
    }

    close(): void {
        this.gesture.set(null);
    }

    /** Enter in the reason submits the form whatever the button shows: one request at a time. */
    confirm(): void {
        const rule = this.rule();
        const gesture = this.gesture();
        if (!rule || !gesture || this.busy()) return;
        const reason = this.reason().trim() || null;
        const call =
            gesture === 'refuse'
                ? this.api.refuse(rule.id, reason)
                : gesture === 'retire'
                  ? this.api.retire(rule.id, reason)
                  : this.api.revoke(rule.id, reason);
        this.run(call);
    }

    /**
     * The rule the server answers is the one shown: its state, and who ended it. The matches are read again
     * since a revocation changes them — the issues it gave back are under review once more.
     */
    private run(call: Observable<TriageRule>): void {
        this.busy.set(true);
        this.gestureError.set(null);
        call.subscribe({
            next: (rule) => {
                this.busy.set(false);
                this.gesture.set(null);
                this.rule.set(rule);
                this.loadMatches(rule.id);
            },
            error: (failure) => {
                this.busy.set(false);
                this.gestureError.set(messageOf(failure, this.i18n.t('triage_rules.gesture_failed')));
            }
        });
    }
}
