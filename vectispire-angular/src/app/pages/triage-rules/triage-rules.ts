import { DatePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { ButtonModule } from '@openng/optimus-ui/button';
import { MessageModule } from '@openng/optimus-ui/message';
import { SelectModule } from '@openng/optimus-ui/select';
import { TagModule } from '@openng/optimus-ui/tag';
import { messageOf } from '@/app/core/api-error';
import { TriageRulesApi } from '@/app/core/api/triage-rules.api';
import type { TriageRule } from '@/app/core/api.models';
import { I18nService } from '@/app/core/i18n/i18n.service';
import { TranslatePipe } from '@/app/core/i18n/translate.pipe';
import { LatestRequest } from '@/app/core/latest-request';
import { SessionStore } from '@/app/core/session.store';
import { TRIAGE_RULE_STATES, TRIAGE_RULE_STATE_KEYS } from '@/app/shared/triage-rule-state';
import { RuleScopes } from './rule-scopes';
import { ruleInWords } from './rule-words';

/**
 * The standing triage rules (decision 0050): what each says, over which scope, and where it stands.
 *
 * Every signed-in account reads it — the server lists the rules whose scope the reader sees — and an
 * account that may write proposes one from here or from the backlog. **The state filter lives in the
 * URL**, like the backlog's: a link meaning "the rules waiting for approval" opens the list with the
 * control showing it.
 */
@Component({
    selector: 'app-triage-rules',
    imports: [DatePipe, FormsModule, RouterLink, ButtonModule, MessageModule, SelectModule, TagModule, TranslatePipe],
    providers: [RuleScopes],
    changeDetection: ChangeDetectionStrategy.Eager,
    templateUrl: './triage-rules.html'
})
export class TriageRules {
    private readonly api = inject(TriageRulesApi);
    private readonly i18n = inject(I18nService);
    private readonly route = inject(ActivatedRoute);
    private readonly router = inject(Router);
    private readonly scopes = inject(RuleScopes);
    private readonly session = inject(SessionStore);
    private readonly request = new LatestRequest();

    /** Proposing is a write the platform governor and the auditor are refused; neither is offered it. */
    readonly canPropose = this.session.canCauseEffects;

    readonly state = signal<string | null>(null);
    readonly rules = signal<TriageRule[] | null>(null);
    readonly error = signal<string | null>(null);

    readonly states = computed(() => {
        this.i18n.translations();
        return TRIAGE_RULE_STATES.map((value) => ({ value, label: this.i18n.t(TRIAGE_RULE_STATE_KEYS[value]) }));
    });

    readonly rows = computed(() => (this.rules() ?? []).map((rule) => ruleInWords(this.i18n, this.scopes, rule)));

    constructor() {
        this.scopes.load();
        this.route.queryParamMap.pipe(takeUntilDestroyed()).subscribe((params) => {
            const asked = params.get('state');
            // A state the list does not know would be a 400 from the server; the link is dropped instead.
            this.state.set(asked && (TRIAGE_RULE_STATES as readonly string[]).includes(asked) ? asked : null);
            this.load();
        });
    }

    stateChanged(): void {
        void this.router.navigate([], {
            relativeTo: this.route,
            queryParams: { state: this.state() ?? undefined },
            replaceUrl: true
        });
    }

    private load(): void {
        this.error.set(null);
        this.request.run(this.api.list(this.state()), {
            next: (rules) => this.rules.set(rules),
            error: (failure) => {
                this.rules.set(null);
                this.error.set(messageOf(failure, this.i18n.t('triage_rules.load_failed')));
            }
        });
    }
}
