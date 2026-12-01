import { DatePipe, NgTemplateOutlet, formatDate } from '@angular/common';
import {
    ChangeDetectionStrategy,
    Component,
    LOCALE_ID,
    computed,
    effect,
    inject,
    input,
    signal,
    untracked
} from '@angular/core';
import { CardModule } from '@openng/optimus-ui/card';
import { MessageModule } from '@openng/optimus-ui/message';
import { TagModule } from '@openng/optimus-ui/tag';
import { messageOf } from '../../core/api-error';
import { ScansApi } from '../../core/api/scans.api';
import type { ScanProvenance, ToolProvenance } from '../../core/api.models';
import { I18nService } from '../../core/i18n/i18n.service';
import { LocalNumberPipe } from '../../core/i18n/local-number.pipe';
import { TranslatePipe } from '../../core/i18n/translate.pipe';
import { LatestRequest } from '../../core/latest-request';

/**
 * What the card has to say. **A failed read is its own state, never "nothing reported"**: an error
 * shown as the old-agent sentence would tell an auditor the executor recorded nothing, when the
 * screen simply could not ask (decision 0007 — absent is not empty).
 */
export type ProvenanceState =
    { state: 'loading' } | { state: 'failed'; message: string } | { state: 'loaded'; provenance: ScanProvenance };

/** One line of what a run read — Grype's database, Semgrep's rules, Gitleaks' configuration. */
export interface ProvenanceDetail {
    label: string;
    /** Null is "not reported", and is said so on screen. */
    value: string | null;
    /** A digest or an identifier, set in monospace and truncated with the whole value on hover. */
    digest: boolean;
}

/**
 * How one scan was made, as its executor recorded it (decision 0049): the commit cloned or the
 * image digest pulled, then one row per scanner that ran.
 *
 * **Every value the executor did not report says "not reported".** A blank cell reads as an empty
 * value, and a value filled in from what Vectispire *would* run — the pinned digest in the source —
 * is exactly what the record exists to replace: it says what was configured, not what ran.
 */
@Component({
    selector: 'app-scan-provenance',
    imports: [DatePipe, NgTemplateOutlet, CardModule, MessageModule, TagModule, TranslatePipe, LocalNumberPipe],
    changeDetection: ChangeDetectionStrategy.Eager,
    templateUrl: './scan-provenance.html'
})
export class ScanProvenanceCard {
    private readonly scansApi = inject(ScansApi);
    private readonly i18n = inject(I18nService);
    private readonly locale = inject(LOCALE_ID);
    /** The scan page keeps this card when only its `id` changes: the earlier answer must not land last. */
    private readonly request = new LatestRequest();

    readonly scanId = input.required<number>();
    readonly state = signal<ProvenanceState>({ state: 'loading' });

    readonly provenance = computed(() => {
        const current = this.state();
        return current.state === 'loaded' ? current.provenance : null;
    });

    readonly failure = computed(() => {
        const current = this.state();
        return current.state === 'failed' ? current.message : null;
    });

    /** What the scan examined, pinned: the commit a clone checked out, or the digest an image pull resolved. */
    readonly subject = computed(() => {
        const provenance = this.provenance();
        if (!provenance) return null;
        return provenance.targetKind === 'container' ? provenance.imageDigest : provenance.scannedCommit;
    });

    /**
     * Each run shaped for its row. Computed rather than a method per binding: `t` reads the bundle's
     * signal, so a language switch rewrites the labels of the details and the sizes.
     */
    readonly rows = computed(() => {
        return (this.provenance()?.tools ?? []).map((run) => ({
            ...run,
            seconds: seconds(run.startedAt, run.endedAt),
            details: this.detailsOf(run),
            size: run.rawBytes === null ? null : this.size(run.rawBytes)
        }));
    });

    constructor() {
        effect(() => {
            const id = this.scanId();
            untracked(() => this.load(id));
        });
    }

    private load(id: number): void {
        this.state.set({ state: 'loading' });
        this.request.run(this.scansApi.provenance(id), {
            next: (provenance) => this.state.set({ state: 'loaded', provenance }),
            error: (response: unknown) =>
                this.state.set({
                    state: 'failed',
                    message: messageOf(response, this.i18n.t('scans.provenance.error_load'))
                })
        });
    }

    /**
     * The details a reader of each tool needs, always listed for the tool that reads them — so that a
     * database Grype did not describe says "not reported" rather than disappearing from the row. The
     * optional ones (the mounted generation, the rule files counted, the fields a redaction removed)
     * are listed when present.
     */
    private detailsOf(run: ToolProvenance): ProvenanceDetail[] {
        const details = run.details ?? {};
        const lines: ProvenanceDetail[] = [];
        const line = (key: string, value: string | null, digest = false) =>
            lines.push({ label: this.i18n.t(key), value, digest });
        switch (run.tool) {
            case 'grype': {
                // The database as the matcher describes it; its shape moved between Grype versions —
                // flat (`built`, `schemaVersion`, `checksum`) then nested under `status`.
                const database = objectOf(details['database']);
                const status = objectOf(database?.['status']);
                const read = (name: string) => scalar(database?.[name]) ?? scalar(status?.[name]);
                line('scans.provenance.detail_db_built', this.dateOf(read('built')));
                line('scans.provenance.detail_db_schema', read('schemaVersion'));
                const checksum = read('checksum');
                if (checksum) line('scans.provenance.detail_db_checksum', checksum, true);
                const generation = scalar(details['databaseGeneration']);
                if (generation) line('scans.provenance.detail_db_generation', generation, true);
                break;
            }
            case 'semgrep': {
                line('scans.provenance.detail_rules_hash', scalar(details['rulesHash']), true);
                line('scans.provenance.detail_rule_tree', scalar(details['ruleTreeSha256']), true);
                const files = details['ruleTreeFiles'];
                if (typeof files === 'number') line('scans.provenance.detail_rule_files', this.i18n.decimal(files, 0));
                break;
            }
            case 'gitleaks':
                line('scans.provenance.detail_config', scalar(details['configSha256']), true);
                break;
        }
        const redacted = details['redactedFields'];
        if (Array.isArray(redacted) && redacted.length > 0) {
            line('scans.provenance.detail_redacted', redacted.map(String).join(', '));
        }
        return lines;
    }

    /** A timestamp in the interface's one pattern; a value that is no date is shown as sent. */
    private dateOf(value: string | null): string | null {
        if (value === null) return null;
        return Number.isFinite(Date.parse(value)) ? formatDate(value, 'dd/MM/yyyy HH:mm', this.locale) : value;
    }

    private size(bytes: number): string {
        if (bytes < 1024) return this.i18n.t('reports.size_bytes', { n: bytes });
        if (bytes < 1024 * 1024) return this.i18n.t('reports.size_kib', { n: this.i18n.decimal(bytes / 1024, 1, 1) });
        return this.i18n.t('reports.size_mib', { n: this.i18n.decimal(bytes / (1024 * 1024), 1, 1) });
    }
}

/** A run's length in seconds, or null when either end is missing or unreadable — never a guessed zero. */
function seconds(startedAt: string | null, endedAt: string | null): number | null {
    if (!startedAt || !endedAt) return null;
    const span = Date.parse(endedAt) - Date.parse(startedAt);
    return Number.isFinite(span) && span >= 0 ? Math.round(span / 100) / 10 : null;
}

function objectOf(value: unknown): Record<string, unknown> | null {
    return value !== null && typeof value === 'object' && !Array.isArray(value)
        ? (value as Record<string, unknown>)
        : null;
}

/** A detail's value as text; an empty string or an object is not a value a reader can use. */
function scalar(value: unknown): string | null {
    if (typeof value === 'string') return value.length > 0 ? value : null;
    if (typeof value === 'number' || typeof value === 'boolean') return String(value);
    return null;
}
