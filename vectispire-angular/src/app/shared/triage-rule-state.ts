import type { I18nService } from '../core/i18n/i18n.service';
import { keyFor } from '../core/i18n/literal-keys';

/** The six states the server writes (`TriageRuleState`); `TRIAGE_RULE_STATES` in `core/testing/contract.ts`. */
export type TriageRuleState = 'pending_approval' | 'active' | 'retired' | 'revoked' | 'lapsed' | 'refused';

/** The list's filter, in the order a rule lives them. */
export const TRIAGE_RULE_STATES: readonly TriageRuleState[] = [
    'pending_approval',
    'active',
    'retired',
    'revoked',
    'lapsed',
    'refused'
];

/** Literal keys (decision 0019): a key built from the state is one the i18n check cannot read. */
export const TRIAGE_RULE_STATE_KEYS = {
    pending_approval: 'triage_rules.state.pending_approval',
    active: 'triage_rules.state.active',
    retired: 'triage_rules.state.retired',
    revoked: 'triage_rules.state.revoked',
    lapsed: 'triage_rules.state.lapsed',
    refused: 'triage_rules.state.refused'
} as const satisfies Record<TriageRuleState, string>;

/** Open set: a state this client does not know is shown as sent. */
export function triageRuleStateLabel(i18n: I18nService, state: string): string {
    const key = keyFor(TRIAGE_RULE_STATE_KEYS, state);
    return key ? i18n.t(key) : state;
}

/**
 * Only `active` settles anything, and it is the one state shown as in force. A waiting rule is amber —
 * somebody has to act on it — and the four ended states are grey: none decides anything new, and a
 * revoked rule painted red would read as a failure rather than as a person's choice.
 */
export function triageRuleStateTone(state: string): 'success' | 'warn' | 'secondary' {
    if (state === 'active') return 'success';
    if (state === 'pending_approval') return 'warn';
    return 'secondary';
}
