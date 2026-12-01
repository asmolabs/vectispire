import { describe, expect, it } from 'vitest';
import { asSchema, asSchemaList } from './contract';

/**
 * The checker that reads a fixture against the control plane's own document.
 *
 * <p><b>Its cases are the failures this session actually found</b>, not invented ones. A fixture
 * that spread a nested summary flat; a fixture that omitted a field the server always sends.
 * Both passed their suites, because a literal nobody checks is simply a different test passing.
 */
describe('the fixture checker', () => {
    it('accepts a fixture shaped as the document says', () => {
        const detail = asSchema('ScanDetail', {
            scan: {
                id: 34,
                status: 'completed',
                branch: 'master',
                targetKind: 'repository',
                targetName: 'Arm Libs Spring',
                targetId: 5,
                createdAt: '2026-08-21T05:03:00Z',
                durationMs: 1200,
                error: null,
                claimedBy: null,
                notBefore: null,
                attempts: 1,
                findingsCount: 0,
                newIssuesCount: 0,
                resolvedIssuesCount: 0
            },
            hasSbom: false,
            findings: [],
            findingsTotal: 0,
            findingsTruncated: false,
            subPath: null,
            projectType: null,
            projectVersion: null,
            plugins: [],
            examinedTypes: null
        });

        expect(detail.hasSbom).toBe(false);
    });

    /**
     * The scan detail bug, as a test. The screen read `detail.id`; the server nests the summary
     * under `scan`, and ten fields of the header rendered blank while the fixture agreed with the
     * screen.
     */
    it('refuses a fixture that spreads a nested shape flat', () => {
        expect(() =>
            asSchema('ScanDetail', {
                // @ts-expect-error the compiler refuses it as well, since `asSchema` holds a fixture to its model
                id: 34,
                status: 'completed',
                branch: 'master',
                hasSbom: false,
                findings: [],
                findingsTotal: 0,
                findingsTruncated: false
            })
        ).toThrow(/ScanDetail\.id: the fixture carries this, the document does not declare it/);
    });

    it('refuses a fixture that omits what the document marks always sent', () => {
        // @ts-expect-error the model claims the two booleans, which the compiler checks too
        expect(() => asSchema('UserSummary', { username: 'c.moreau', role: 'USER' })).toThrow(
            /mustChangePassword: the document marks this always sent/
        );
    });

    it('refuses a scalar of the wrong type, at the path where it sits', () => {
        expect(() =>
            // @ts-expect-error a number where the model says string, refused by the compiler first
            asSchema('TeamSummary', { id: 4, name: 7, memberCount: 0, targetCount: 0, notified: false })
        ).toThrow(/TeamSummary\.name: the document says string, the fixture holds number/);
    });

    /**
     * `null` passes everywhere, deliberately: the document marks nothing nullable while this
     * server sends `displayName: null`. Refusing it would reject fixtures that are exactly right.
     */
    it('accepts null wherever the server may send it', () => {
        const user = asSchema('UserSummary', {
            username: 'c.moreau',
            displayName: null,
            role: 'USER',
            mustChangePassword: false,
            mfaEnabled: false
        });

        expect(user.displayName).toBeNull();
    });

    it('checks each element of a list, and says which one', () => {
        expect(() =>
            asSchemaList('TeamSummary', [
                { id: 1, name: 'ok', description: null, memberCount: 0, targetCount: 0, notified: false },
                // @ts-expect-error a key the model does not have
                { nom: 'oops' }
            ])
        ).toThrow(/nom: the fixture carries this/);
    });

    /**
     * The roles are a Java `String` on the wire, so the document declares no enum for them — and
     * three specs signed in as `ADMINISTRATOR` or demoted to `READER`, two roles no server sends.
     */
    it('refuses a role the server never sends, even where the document says only "string"', () => {
        expect(() =>
            asSchema('UserSummary', {
                username: 'admin',
                displayName: null,
                role: 'ADMINISTRATOR',
                mustChangePassword: false,
                mfaEnabled: false
            })
        ).toThrow(/UserSummary\.role: the server sends one of "SUPERUSER", "ADMIN".*the fixture holds "ADMINISTRATOR"/);
    });

    it('follows a closed vocabulary into a nested schema, and into a list', () => {
        expect(() =>
            asSchema('UserListing', {
                users: [
                    {
                        id: 1,
                        username: 'r',
                        email: null,
                        displayName: null,
                        role: 'READER',
                        isActive: true,
                        mustChangePassword: false,
                        federated: false,
                        createdAt: '2026-01-01T00:00:00Z',
                        activeSessions: 0,
                        mfaEnabled: false,
                        scimManaged: false
                    }
                ],
                currentUserId: 1,
                total: 1
            })
        ).toThrow(/UserListing\.users\[0\]\.role: .*"READER"/);
    });

    it('refuses a scan status in the wrong case: the server writes the lower-case wire name', () => {
        expect(() => asSchema('QueuedScan', { id: 1, status: 'SCANNING' })).toThrow(/QueuedScan\.status/);
        expect(asSchema('QueuedScan', { id: 1, status: 'scanning' }).status).toBe('scanning');
    });

    /**
     * OpenAPI 3.1 says "may be null" as a list of types — `HighImpactFix.recommendedVersion` is
     * `["string", "null"]`. Null passes, and the other type is still the one a value is held to.
     */
    it('reads a type listed beside null as that type', () => {
        const fix = {
            packageName: 'openssl',
            currentVersion: '3.0.1',
            cveCountResolved: 1,
            criticalCveCount: 0,
            highCveCount: 1,
            estimatedHours: 1,
            leverageScore: 1,
            affectedCves: [],
            affectedTargetNames: []
        };
        expect(asSchema('HighImpactFix', { ...fix, recommendedVersion: null }).recommendedVersion).toBeNull();
        expect(() =>
            // @ts-expect-error a number where the model says string or null
            asSchema('HighImpactFix', { ...fix, recommendedVersion: 3 })
        ).toThrow(/HighImpactFix\.recommendedVersion: the document says string, the fixture holds number/);
    });

    /** A fixture pointing at a schema nobody publishes is a fixture nobody can check. */
    // `ToolProvenance.details` is a `Map<String, Object>`, published as `additionalProperties: {}`.
    it('accepts any value where the document declares a value of any shape', () => {
        const run = asSchema('ToolProvenance', {
            tool: 'grype',
            imageRef: 'anchore/grype:v0.87.0',
            imageDigest: null,
            toolVersion: null,
            startedAt: '2026-11-30T09:15:02Z',
            endedAt: '2026-11-30T09:15:14Z',
            exitCode: 0,
            details: { database: { built: '2026-11-29T01:23:45Z' }, databaseGeneration: 'g1', files: 4, tags: ['a'] },
            rawKept: false,
            rawSha256: null,
            rawBytes: null,
            rawAbsentReason: null
        });

        expect(run.details['databaseGeneration']).toBe('g1');
        // The shape around it is still checked.
        // @ts-expect-error a word where the document says integer, which is the point of the case
        expect(() => asSchema('ToolProvenance', { ...run, exitCode: 'zero' })).toThrow(/exitCode/);
    });

    it('refuses a schema name the document does not have', () => {
        // @ts-expect-error the name is not one of the document's schemas, and the type says so too
        expect(() => asSchema('NotAThing', {})).toThrow(/no schema called "NotAThing"/);
    });
});
