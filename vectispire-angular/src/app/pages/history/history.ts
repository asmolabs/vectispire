import { DatePipe, LowerCasePipe } from '@angular/common';
import { Component, computed, inject, signal, ChangeDetectionStrategy } from '@angular/core';
import { RouterLink } from '@angular/router';
import { ButtonModule } from '@openng/optimus-ui/button';
import { CardModule } from '@openng/optimus-ui/card';
import { MessageModule } from '@openng/optimus-ui/message';
import { SelectModule } from '@openng/optimus-ui/select';
import { TableModule } from '@openng/optimus-ui/table';
import { TagModule } from '@openng/optimus-ui/tag';
import { ScansApi } from '../../core/api/scans.api';
import { DocumentsApi } from '../../core/api/documents.api';
import { I18nService } from '../../core/i18n/i18n.service';
import { triageStatusLabel } from '../../shared/triage-status';
import { saveDocument, saveJson } from '../../core/download';
import { LatestRequest } from '../../core/latest-request';
import { messageOf } from '../../core/api-error';
import type { HistoryDossier, HistoryIssue, HistoryRepository } from '../../core/api.models';

/**
 * Severity as a rank, in the order the issues screen already uses.
 *
 * **Numeric and not the word, because the word sorts wrong.** Alphabetically "low" falls between
 * "high" and "medium", so a table sorting the label puts a low finding above a medium one — a
 * reader scanning the top of the list for what matters would be reading the wrong rows. The rank
 * is attached to each row for the same reason: the table sorts what it is given, and giving it
 * the label is giving it the alphabet.
 *
 * An unrecognised value ranks last rather than first: a severity nobody has mapped is not
 * evidence of danger, and putting it above "critical" would push the real ones down.
 */
const SEVERITY_RANK: Record<string, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
    negligible: 4,
    unknown: 5
};

/** A finding carrying its rank, so the column can sort on a number the reader never sees. */
type RankedIssue = HistoryIssue & { severityRank: number };

/**
 * The trail that shows a finding was taken into account.
 *
 * **Not another view of the backlog.** The issues screen answers "what is open now"; this one
 * answers "what did we see, when, on which version, and what did we decide" — for a reader who
 * has to be convinced after the fact and was not there.
 *
 * The exports are on this page rather than behind a menu because they are the point of it: what
 * gets handed to an auditor is a file, not a URL into an application they cannot log into.
 */
import { TranslatePipe } from '../../core/i18n/translate.pipe';
import { LocalNumberPipe } from '../../core/i18n/local-number.pipe';
import { SeverityLabelPipe, severityTone } from '@/app/shared/severity';
import { IssueStatePipe, ScanStatusPipe } from '@/app/shared/scan-status';

@Component({
    selector: 'app-history',
    imports: [
        DatePipe,
        LowerCasePipe,
        RouterLink,
        CardModule,
        TableModule,
        TagModule,
        MessageModule,
        ButtonModule,
        SelectModule,
        TranslatePipe,
        LocalNumberPipe,
        SeverityLabelPipe,
        IssueStatePipe,
        ScanStatusPipe
    ],
    changeDetection: ChangeDetectionStrategy.Eager,
    templateUrl: './history.html'
})
export class History {
    private readonly scansApi = inject(ScansApi);
    private readonly documentsApi = inject(DocumentsApi);
    private readonly i18n = inject(I18nService);

    readonly repositories = signal<HistoryRepository[]>([]);
    readonly dossier = signal<HistoryDossier | null>(null);
    readonly loadingList = signal(true);
    readonly error = signal<string | null>(null);

    readonly selectedId = computed(() => this.dossier()?.repository.id ?? null);

    /** Latest click wins: a slow dossier replaced the one opened after it, and the exports then
     *  followed the dossier on screen rather than the row the reader had chosen. */
    private readonly dossierLoad = new LatestRequest();

    constructor() {
        this.scansApi.historyRepositories().subscribe({
            next: (rows) => {
                this.repositories.set(rows);
                this.loadingList.set(false);
                // Opening the most recently scanned target rather than none: the page exists to
                // be read, and an empty right-hand side is a click everybody has to make.
                if (rows.length > 0) {
                    this.open(rows[0]);
                }
            },
            error: (response: unknown) => {
                this.loadingList.set(false);
                this.error.set(messageOf(response, this.i18n.t('history.load_failed')));
            }
        });
    }

    open(repository: HistoryRepository): void {
        this.dossierLoad.run(this.scansApi.historyDossier(repository.id), {
            next: (file) => this.dossier.set(ranked(file)),
            error: (response: unknown) =>
                this.error.set(messageOf(response, this.i18n.t('history.dossier_load_failed')))
        });
    }

    download(format: 'pdf' | 'csv'): void {
        const id = this.selectedId();
        if (id === null) {
            return;
        }
        // Through HttpClient, never a navigation: there is no session cookie here. The token
        // lives in memory and only the interceptor puts it on a request.
        this.documentsApi.downloadDocument(`/api/v1/history/repositories/${id}/export.${format}`).subscribe({
            next: (response) => saveDocument(response, `vectispire-history-${id}.${format}`),
            // A Blob body: messageOf answers with the fallback, which is what can be said here.
            error: (response: unknown) => this.error.set(messageOf(response, this.i18n.t('history.export_failed')))
        });
    }

    downloadVex(scanId: number): void {
        this.documentsApi.getScanVex(scanId).subscribe({
            next: (vexDoc) => {
                saveJson(vexDoc, `scan-${scanId}-openvex.json`);
            },
            error: (response: unknown) =>
                this.error.set(messageOf(response, this.i18n.t('history.vex_download_failed')))
        });
    }

    /**
     * The dossier's scans with what each finding's row shows worked out once — its tint, its component,
     * its triage and each decision's transition in words — per dossier or language, not per binding on
     * every pass. Spread rather than wrapped, so the table still sorts on the rows' own `severityRank`;
     * `t` reads the bundle's signal, so a switch recomputes the words.
     */
    readonly scans = computed(() =>
        (this.dossier()?.scans ?? []).map((scan) => ({
            ...scan,
            issues: scan.issues.map((issue) => ({
                ...issue,
                tone: severityTone(issue.severity),
                componentText: componentOf(issue),
                triage: this.triageLabel(issue.triageStatus),
                decisions: issue.decisions.map((decision) => ({
                    ...decision,
                    fromLabel: this.triageLabel(decision.fromStatus),
                    toLabel: this.triageLabel(decision.toStatus)
                }))
            }))
        }))
    );

    private triageLabel(status: string | null): string {
        if (!status) {
            return '—';
        }
        return triageStatusLabel(this.i18n, status);
    }
}

/** What a finding is in: the package and its version, or else the file. */
function componentOf(issue: {
    packageName: string | null;
    packageVersion: string | null;
    filePath: string | null;
}): string {
    if (issue.packageName) {
        return issue.packageVersion ? `${issue.packageName} ${issue.packageVersion}` : issue.packageName;
    }
    return issue.filePath ?? '—';
}

/**
 * Ranks and orders every scan's findings, worst first.
 *
 * <p>Done on arrival rather than left to the table's default order, which is the server's — the
 * order rows were written, in which a critical finding can sit below thirty low ones. The reader
 * of this page is answering "was this taken seriously"; the answer must be at the top.
 *
 * <p>Copies rather than sorting in place: the dossier is what the exports read, and a shared array
 * reordered underneath them would change a PDF's contents as a side effect of opening a screen.
 */
function ranked(dossier: HistoryDossier): HistoryDossier {
    return {
        ...dossier,
        scans: dossier.scans.map((scan) => ({
            ...scan,
            issues: scan.issues
                .map((issue): RankedIssue => ({
                    ...issue,
                    severityRank: SEVERITY_RANK[issue.severity ?? 'unknown'] ?? SEVERITY_RANK['unknown']
                }))
                .sort((left, right) => left.severityRank - right.severityRank)
        }))
    };
}
