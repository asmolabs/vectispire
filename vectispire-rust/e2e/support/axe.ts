import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/** WCAG 2.1 AA, as far as a machine can tell: the rules axe tags with a success criterion, levels A and AA. */
export const WCAG_21_AA = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'];

export interface Exception {
    rule: string;
    screen: string;
    reason: string;
    line: number;
}

export interface Found {
    screen: string;
    rule: string;
    impact: string;
    target: string;
    summary: string;
}

const here = dirname(fileURLToPath(import.meta.url));

/** `axe-exceptions.txt`, read strictly: a line without its reason is refused rather than ignored. */
export function exceptions(): Exception[] {
    const text = readFileSync(join(here, '..', 'axe-exceptions.txt'), 'utf8');
    return text.split('\n').flatMap((raw, index) => {
        const line = raw.trim();
        if (!line || line.startsWith('#')) return [];
        const [rule, screen, ...rest] = line.split(/\s+/);
        const reason = rest.join(' ').trim();
        if (!rule || !screen || reason.length < 10) {
            throw new Error(`axe-exceptions.txt:${index + 1}: "<rule> <screen|*> <reason>" — the reason is required`);
        }
        return [{ rule, screen, reason, line: index + 1 }];
    });
}

/** Every WCAG A/AA violation on the page as it is drawn now, one entry per element. */
export async function violations(page: Page, screen: string): Promise<Found[]> {
    const { violations } = await new AxeBuilder({ page }).withTags(WCAG_21_AA).analyze();
    return violations.flatMap((violation) =>
        violation.nodes.map((node) => ({
            screen,
            rule: violation.id,
            impact: violation.impact ?? 'unknown',
            target: node.target.join(' '),
            summary: (node.failureSummary ?? violation.help).replace(/\s+/g, ' '),
        })),
    );
}

export function describe(found: Found): string {
    return `${found.screen} — ${found.rule} (${found.impact}): ${found.target} — ${found.summary}`;
}
