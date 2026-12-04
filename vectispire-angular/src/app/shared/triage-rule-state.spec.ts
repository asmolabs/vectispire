import { TestBed } from '@angular/core/testing';
import { describe, expect, it } from 'vitest';
import { I18nService } from '@/app/core/i18n/i18n.service';
import { missingFromBundles } from '@/app/core/testing/bundles';
import { useEnglish } from '@/app/core/testing/english';
import { VEX_JUSTIFICATION_KEYS } from '@/app/pages/triage-rules/rule-words';
import {
    TRIAGE_RULE_STATE_KEYS,
    TRIAGE_RULE_STATES,
    triageRuleStateLabel,
    triageRuleStateTone
} from './triage-rule-state';

describe('a standing rule’s state in words', () => {
    it('names every state the server writes in both bundles', () => {
        expect(missingFromBundles(Object.values(TRIAGE_RULE_STATE_KEYS))).toEqual([]);
        expect(missingFromBundles(Object.values(VEX_JUSTIFICATION_KEYS))).toEqual([]);
        expect([...TRIAGE_RULE_STATES].sort()).toEqual(Object.keys(TRIAGE_RULE_STATE_KEYS).sort());
    });

    it('shows a state it does not know as sent', () => {
        useEnglish();
        const i18n = TestBed.inject(I18nService);
        expect(triageRuleStateLabel(i18n, 'revoked')).toBe('Revoked');
        expect(triageRuleStateLabel(i18n, 'suspended')).toBe('suspended');
    });

    it('paints only an active rule as in force, and a waiting one as needing someone', () => {
        expect(triageRuleStateTone('active')).toBe('success');
        expect(triageRuleStateTone('pending_approval')).toBe('warn');
        for (const ended of ['retired', 'revoked', 'lapsed', 'refused']) {
            expect(triageRuleStateTone(ended)).toBe('secondary');
        }
    });
});
