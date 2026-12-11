import { Component, inject, signal, ChangeDetectionStrategy } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { BrandingService } from '@/app/core/branding.service';
import { BuildApi } from '@/app/core/api/build.api';
import { BuildIdentity } from '@/app/core/api.models';
import { TranslatePipe } from '@/app/core/i18n/translate.pipe';

@Component({
    selector: 'app-footer',
    imports: [TranslatePipe],
    changeDetection: ChangeDetectionStrategy.Eager,
    template: `<div
        class="layout-footer flex flex-wrap items-center justify-between gap-3 text-xs text-muted-color px-4 py-3"
    >
        <div>
            <span class="font-semibold text-surface-900 dark:text-surface-0">{{ branding.brandName() }}</span>
            <span class="mx-1.5 opacity-40">—</span>
            <span>{{ 'footer.tagline' | translate }}</span>
        </div>
        <div class="flex items-center gap-1.5">
            <span>{{ 'footer.powered_by' | translate }}</span>
            <a
                [href]="branding.gitlabUrl()"
                target="_blank"
                rel="noopener noreferrer"
                class="font-semibold text-primary hover:underline inline-flex items-center gap-1"
                [attr.aria-label]="'footer.repository_link' | translate"
            >
                <i class="pi pi-code text-xs"></i>
                <span>Vectispire</span>
            </a>
        </div>
        @if (build(); as identity) {
            @if (identity.version || identity.commit) {
                <!-- Which build this is, for an auditor or a defect report: the version alone does not
                     say it, since every build of develop after a tag states that tag's version. The short
                     commit is what fits; the full one is in the title and selectable as text.
                     No opacity on the line: the muted token is already at the contrast floor, and
                     dimming it further failed WCAG AA (1.4.3) in the light theme. -->
                <div class="basis-full text-center" data-testid="footer-build">
                    @if (identity.version) {
                        <span>{{ 'footer.version' | translate: { version: identity.version } }}</span>
                    }
                    @if (identity.version && identity.commit) {
                        <span class="mx-1.5 opacity-40">·</span>
                    }
                    @if (identity.commit; as commit) {
                        <span [attr.title]="'footer.commit_title' | translate: { commit }">
                            {{ 'footer.commit' | translate }}
                            <code class="font-mono select-all">{{ commit.slice(0, 12) }}</code>
                        </span>
                    }
                </div>
            }
        }
    </div>`
})
export class AppFooter {
    branding = inject(BrandingService);

    /** Null until the server answers, and left null if it does not: the footer then says nothing of the build. */
    readonly build = signal<BuildIdentity | null>(null);

    constructor() {
        inject(BuildApi)
            .identity()
            .pipe(takeUntilDestroyed())
            .subscribe({ next: (identity) => this.build.set(identity), error: () => this.build.set(null) });
    }
}
