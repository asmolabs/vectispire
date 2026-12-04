import type { TriageRule } from '@/app/core/api.models';
import type { I18nService } from '@/app/core/i18n/i18n.service';
import { keyFor } from '@/app/core/i18n/literal-keys';
import { findingTypeLabel } from '@/app/shared/finding-types';
import { triageRuleStateLabel, triageRuleStateTone } from '@/app/shared/triage-rule-state';
import { triageStatusLabel } from '@/app/shared/triage-status';
import type { RuleScopes } from './rule-scopes';

/** The two statuses a rule may write (decision 0050 §2): `fixed` cannot be known in advance. */
export const RULE_STATUSES = ['not_affected', 'will_not_fix'] as const;

/** The VEX justifications a `not_affected` rule carries, with the words the triage dialog uses. */
export const VEX_JUSTIFICATION_KEYS = {
    component_not_present: 'issues.vex.component_not_present',
    vulnerable_code_not_present: 'issues.vex.vulnerable_code_not_present',
    vulnerable_code_not_in_execute_path: 'issues.vex.vulnerable_code_not_in_execute_path',
    vulnerable_code_cannot_be_controlled_by_adversary: 'issues.vex.vulnerable_code_cannot_be_controlled_by_adversary',
    inline_mitigations_already_exist: 'issues.vex.inline_mitigations_already_exist'
} as const;

/** An unknown justification is shown as sent. */
export function justificationLabel(i18n: I18nService, value: string | null): string | null {
    if (!value) return null;
    const key = keyFor(VEX_JUSTIFICATION_KEYS, value);
    return key ? i18n.t(key) : value;
}

/** A rule with its words worked out once, per rule and language, not per binding. */
export function ruleInWords(i18n: I18nService, scopes: RuleScopes, rule: TriageRule) {
    return {
        rule,
        stateLabel: triageRuleStateLabel(i18n, rule.state),
        tone: triageRuleStateTone(rule.state),
        typeLabel: findingTypeLabel(i18n, rule.findingType),
        statusLabel: triageStatusLabel(i18n, rule.status),
        justificationLabel: justificationLabel(i18n, rule.justification),
        scopeLabel: scopes.describe(rule.repositoryId, rule.projectId)
    };
}

export type RuleInWords = ReturnType<typeof ruleInWords>;
