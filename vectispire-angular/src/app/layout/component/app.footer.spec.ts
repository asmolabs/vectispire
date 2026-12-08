import { TestBed } from '@angular/core/testing';
import { describe, beforeEach, it, expect, vi } from 'vitest';
import { ComponentFixture } from '@angular/core/testing';
import { AppFooter } from './app.footer';
import { BrandingService } from '@/app/core/branding.service';
import { I18nService } from '@/app/core/i18n/i18n.service';
import { of, Subject } from 'rxjs';
import { HttpClient } from '@angular/common/http';
import { AuthApi } from '@/app/core/api/auth.api';
import { BuildApi } from '@/app/core/api/build.api';
import { BuildIdentity } from '@/app/core/api.models';

describe('AppFooter', () => {
    let fixture: ComponentFixture<AppFooter>;
    let branding: BrandingService;
    let build: Subject<BuildIdentity>;

    const mockEn = {
        footer: {
            tagline: 'Application security posture management',
            powered_by: 'Powered by',
            version: 'Version {{version}}',
            commit: 'commit',
            commit_title: 'Built from commit {{commit}}'
        }
    };

    beforeEach(async () => {
        build = new Subject<BuildIdentity>();
        const mockHttp = {
            get: vi.fn().mockReturnValue(of(mockEn))
        };
        const mockApi = {
            signInMethods: vi.fn().mockReturnValue(
                of({
                    configured: false,
                    label: null,
                    password: true,
                    brandName: 'Vectispire',
                    gitlabUrl: 'https://github.com/asmolabs/vectispire'
                })
            )
        };

        await TestBed.configureTestingModule({
            imports: [AppFooter],
            providers: [
                BrandingService,
                I18nService,
                { provide: HttpClient, useValue: mockHttp },
                { provide: AuthApi, useValue: mockApi },
                { provide: BuildApi, useValue: { identity: () => build } }
            ]
        }).compileComponents();

        const i18n = TestBed.inject(I18nService);
        i18n.translations.set(mockEn);
        i18n.isLoaded.set(true);

        branding = TestBed.inject(BrandingService);
        fixture = TestBed.createComponent(AppFooter);
        fixture.detectChanges();
    });

    it('displays brand name and Powered by Vectispire with GitLab link', () => {
        branding.brandName.set('Acme Corp');
        branding.gitlabUrl.set('https://github.com/asmolabs/vectispire');
        fixture.detectChanges();

        const element = fixture.nativeElement as HTMLElement;
        expect(element.textContent).toContain('Acme Corp');
        expect(element.textContent).toContain('Powered by');
        expect(element.textContent).toContain('Vectispire');

        const link = element.querySelector('a');
        expect(link).toBeTruthy();
        expect(link?.getAttribute('href')).toBe('https://github.com/asmolabs/vectispire');
        expect(link?.getAttribute('target')).toBe('_blank');
    });

    it('shows the version and the short commit, the full one in the title', () => {
        const commit = 'bfb7f280745d0414f6e4a099fe1d847ae88e17f2';
        build.next({ version: '1.0.0-rc.4', commit });
        fixture.detectChanges();

        const line = (fixture.nativeElement as HTMLElement).querySelector('[data-testid="footer-build"]');
        expect(line?.textContent).toContain('Version 1.0.0-rc.4');
        expect(line?.querySelector('code')?.textContent).toBe('bfb7f280745d');
        expect(line?.querySelector('[title]')?.getAttribute('title')).toBe(`Built from commit ${commit}`);
    });

    it('shows the version alone when the build could not tell its commit', () => {
        build.next({ version: '1.0.0-rc.4', commit: null });
        fixture.detectChanges();

        const line = (fixture.nativeElement as HTMLElement).querySelector('[data-testid="footer-build"]');
        expect(line?.textContent).toContain('Version 1.0.0-rc.4');
        expect(line?.querySelector('code')).toBeNull();
    });

    it('draws no empty line when the build stated neither', () => {
        build.next({ version: null, commit: null });
        fixture.detectChanges();

        expect((fixture.nativeElement as HTMLElement).querySelector('[data-testid="footer-build"]')).toBeNull();
    });

    it('says nothing of the build before the server answers or when it refuses', () => {
        const element = fixture.nativeElement as HTMLElement;
        expect(element.querySelector('[data-testid="footer-build"]')).toBeNull();

        build.error(new Error('401'));
        fixture.detectChanges();
        expect(element.querySelector('[data-testid="footer-build"]')).toBeNull();
    });
});
