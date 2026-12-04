import { Injectable, computed, inject, signal } from '@angular/core';
import { SolutionsApi } from '@/app/core/api/solutions.api';
import { TargetsApi } from '@/app/core/api/targets.api';
import { I18nService } from '@/app/core/i18n/i18n.service';

export interface ScopeOption {
    id: number;
    label: string;
}

/**
 * The repositories and projects a rule can name, and their names.
 *
 * A rule carries the ids only. The names come from the two reads every other screen uses — the
 * repository list and the solutions tree — both filtered by what the reader sees, so the form never
 * offers a scope the server would answer with 404.
 *
 * **A scope these reads do not hold is named by its number**, as the backlog names a project the tree
 * does not show: "unknown" for a hidden scope and a name for a visible one would be the difference the
 * server's 404 is careful not to make. A failed read degrades to numbers, never to an error over the page.
 *
 * Provided by each screen, so each visit reads afresh.
 */
@Injectable()
export class RuleScopes {
    private readonly targetsApi = inject(TargetsApi);
    private readonly solutionsApi = inject(SolutionsApi);
    private readonly i18n = inject(I18nService);

    readonly repositories = signal<ScopeOption[]>([]);
    /**
     * Every project the tree shows, as "Solution / Project", and whether the reader sees all of it: a rule
     * covers a project only for a reader who sees it whole (404 otherwise), so a partly seen one is named
     * but not offered.
     */
    private readonly projects = signal<(ScopeOption & { whole: boolean })[]>([]);
    readonly proposableProjects = computed(() =>
        this.projects()
            .filter((project) => project.whole)
            .map(({ id, label }) => ({ id, label }))
    );
    private requested = false;

    load(): void {
        if (this.requested) return;
        this.requested = true;
        this.targetsApi.repositories().subscribe({
            next: (rows) => this.repositories.set(rows.map((row) => ({ id: row.id, label: row.displayName }))),
            error: () => undefined
        });
        this.solutionsApi.solutionTree().subscribe({
            next: (tree) =>
                this.projects.set(
                    tree.solutions.flatMap((solution) =>
                        solution.projects.map((project) => ({
                            id: project.id,
                            label: `${solution.name} / ${project.name}`,
                            whole: !project.partial
                        }))
                    )
                ),
            error: () => undefined
        });
    }

    /** "Repository payments-api" or "Project Payments / Gateway", by number when the reads do not hold it. */
    describe(repositoryId: number | null | undefined, projectId: number | null | undefined): string {
        if (repositoryId != null) {
            const name = this.repositories().find((row) => row.id === repositoryId)?.label ?? `#${repositoryId}`;
            return this.i18n.t('triage_rules.scope_repository', { name });
        }
        if (projectId != null) {
            const name = this.projects().find((row) => row.id === projectId)?.label ?? `#${projectId}`;
            return this.i18n.t('triage_rules.scope_project', { name });
        }
        return '—';
    }
}
