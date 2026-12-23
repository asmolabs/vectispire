import { createCipheriv, createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';

const BASE = required('VECTISPIRE_BASE_URL');
const PHASE = process.argv.find((a) => a.startsWith('--phase='))?.slice('--phase='.length);
const STATE_DIR = '/seed-state';
const ACCOUNTS_FILE = `${STATE_DIR}/.screenshots-accounts.json`;
const CONTEXT_FILE = `${STATE_DIR}/.seed-context.json`;

function required(name) {
    const value = process.env[name];
    if (!value) throw new Error(`${name} is not set`);
    return value;
}

function totp(base32Secret, at = Date.now()) {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let bits = '';
    for (const char of base32Secret.replace(/=+$/, '').toUpperCase()) {
        const value = alphabet.indexOf(char);
        if (value < 0) throw new Error(`not base32: ${char}`);
        bits += value.toString(2).padStart(5, '0');
    }
    const key = Buffer.alloc(Math.floor(bits.length / 8));
    for (let i = 0; i < key.length; i++) key[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(Math.floor(at / 1000 / 30)));
    const mac = createHmac('sha1', key).update(counter).digest();
    const offset = mac[mac.length - 1] & 0x0f;
    const number = (mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
    return number.toString().padStart(6, '0');
}

async function api(method, path, body, token, contentType = 'application/json') {
    const headers = {};
    if (token) headers['Authorization'] = `Bearer ${token}`;
    let payload;
    if (body !== undefined && body !== null) {
        headers['Content-Type'] = contentType;
        payload = contentType === 'application/json' ? JSON.stringify(body) : body;
    }
    const response = await fetch(new URL(path, BASE), { method, headers, body: payload });
    const text = await response.text();
    if (!response.ok) {
        throw new Error(`${method} ${path} -> ${response.status}: ${text}`);
    }
    return text ? JSON.parse(text) : {};
}

async function loginWithMfa(account) {
    const first = await api('POST', '/api/v1/auth/login', {
        username: account.username,
        password: account.password,
    });
    if (!first.mfa_required) return first.token;
    const code = account.backupCodes.shift();
    if (!code) throw new Error(`out of backup codes for ${account.username}`);
    const verified = await api('POST', '/api/v1/auth/mfa/verify', {
        mfa_token: first.mfa_token,
        code,
    });
    return verified.token;
}

async function setupUser(username, password, role, email, displayName, adminToken) {
    const tempPassword = `${password}-Init1`;
    const created = await api(
        'POST',
        '/api/v1/users',
        { username, password: tempPassword, role, email, displayName },
        adminToken,
    );
    const first = await api('POST', '/api/v1/auth/login', { username, password: tempPassword });
    await api(
        'POST',
        '/api/v1/auth/change-password',
        { currentPassword: tempPassword, newPassword: password },
        first.token,
    );
    return created;
}

async function enrollMfa(username, password) {
    const restricted = await api('POST', '/api/v1/auth/login', { username, password });
    const setup = await api('POST', '/api/v1/auth/mfa/setup', {}, restricted.token);
    const enrolledAt = Date.now();
    const enabled = await api(
        'POST',
        '/api/v1/auth/mfa/enable',
        { password, secret: setup.secret, code: totp(setup.secret, enrolledAt) },
        restricted.token,
    );
    return {
        username,
        password,
        secret: setup.secret,
        backupCodes: enabled.backupCodes,
        lastStep: Math.floor(enrolledAt / 30_000),
    };
}

function sqlStr(v) {
    if (v === null || v === undefined) return 'NULL';
    return `'${String(v).replace(/\\/g, '\\\\').replace(/'/g, "''")}'`;
}

function sealSecret(keyBase64, plain, context) {
    const key = Buffer.from(keyBase64, 'base64');
    if (key.length !== 32) throw new Error(`expected 32-byte key, got ${key.length}`);
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, nonce);
    cipher.setAAD(Buffer.from(context, 'utf8'));
    const encrypted = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `v2:${Buffer.concat([nonce, encrypted, tag]).toString('base64')}`;
}

async function runPre() {
    mkdirSync(STATE_DIR, { recursive: true });
    const username = process.env['VECTISPIRE_E2E_USERNAME'] ?? 'admin';
    const first = required('VECTISPIRE_E2E_PASSWORD');
    const password = `${first}-Demo9`;

    const signedIn = await api('POST', '/api/v1/auth/login', { username, password: first });
    await api(
        'POST',
        '/api/v1/auth/change-password',
        { currentPassword: first, newPassword: password },
        signedIn.token,
    );
    const admin = await enrollMfa(username, password);
    const adminToken = await loginWithMfa(admin);

    // Seed one SSH key under the previous encryption key before rotating to the active key.
    await api(
        'POST',
        '/api/v1/ssh-keys',
        {
            name: 'legacy-deploy-key',
            privateKey:
                '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACBExampleLegacyDeployKeyMaterial0000000000000000000000000\n-----END OPENSSH PRIVATE KEY-----\n',
            publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILegacyDeployKeyExample000000000000000000 deploy@legacy.example.test',
        },
        adminToken,
    );

    writeFileSync(ACCOUNTS_FILE, JSON.stringify({ admin }, null, 2), { mode: 0o600 });
}

async function runApi() {
    const accounts = JSON.parse(readFileSync(ACCOUNTS_FILE, 'utf8'));
    const adminToken = await loginWithMfa(accounts.admin);
    const caPem = readFileSync(required('VECTISPIRE_DEMO_CA_FILE'), 'utf8');

    // Temporarily disable four-eyes during initial multi-role account seeding, then restore it.
    await api('PUT', '/api/v1/settings', { triage_four_eyes_required: 'false' }, adminToken);

    // Create practitioners across roles.
    const leadPassword = 'Lead-Demo-Password-2026!';
    const cisoPassword = 'Ciso-Demo-Password-2026!';
    const commonPassword = 'User-Demo-Password-2026!';
    const leadUser = await setupUser('lead', leadPassword, 'ADMIN', 'lead@example.test', 'Claire Martin', adminToken);
    const cisoUser = await setupUser('ciso', cisoPassword, 'CISO', 'ciso@example.test', 'Marc Laurent', adminToken);
    const auditorUser = await setupUser('auditor', commonPassword, 'AUDITOR', 'auditor@example.test', 'Sophie Bernard', adminToken);
    const championUser = await setupUser('champion', commonPassword, 'SECURITY_CHAMPION', 'champion@example.test', 'Luc Moreau', adminToken);
    const devUser = await setupUser('developer', commonPassword, 'USER', null, 'Nadia Petit', adminToken);
    await setupUser('audit_reader', commonPassword, 'AUDIT_READER', 'audit-reader@example.test', 'Thomas Girard', adminToken);

    await api('PUT', '/api/v1/settings', { triage_four_eyes_required: 'true' }, adminToken);

    const lead = await enrollMfa('lead', leadPassword);
    const ciso = await enrollMfa('ciso', cisoPassword);
    const leadToken = await loginWithMfa(lead);
    const cisoToken = await loginWithMfa(ciso);
    accounts.lead = lead;
    accounts.ciso = ciso;
    writeFileSync(ACCOUNTS_FILE, JSON.stringify(accounts, null, 2), { mode: 0o600 });

    // Current SSH key + HTTPS tokens.
    const sshKey = await api(
        'POST',
        '/api/v1/ssh-keys',
        {
            name: 'prod-deploy-key',
            privateKey:
                '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACBExampleCurrentDeployKeyMaterial00000000000000000000000\n-----END OPENSSH PRIVATE KEY-----\n',
            publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICurrentDeployKeyExample00000000000000000 deploy@git.example.test',
        },
        adminToken,
    );
    const gitTokenPrimary = await api(
        'POST',
        '/api/v1/git-tokens',
        {
            name: 'gitlab-ci-readonly',
            host: 'git.example.test',
            username: 'vectispire-ro',
            token: 'glpat-demo-readonly-token-1234',
        },
        adminToken,
    );
    await api(
        'POST',
        '/api/v1/git-tokens',
        {
            name: 'github-mirrors',
            host: 'github.com',
            username: 'x-access-token',
            token: 'ghp_DemoMirrorReadOnlyToken00000001',
        },
        adminToken,
    );

    // Solutions and Projects.
    const payments = await api(
        'POST',
        '/api/v1/solutions',
        { name: 'Payments', description: 'Customer checkout, invoicing and settlement services' },
        adminToken,
    );
    const corePlatform = await api(
        'POST',
        '/api/v1/solutions',
        { name: 'Core Platform', description: 'API gateway, edge proxy and background workers' },
        adminToken,
    );
    const checkoutProject = await api(
        'POST',
        `/api/v1/solutions/${payments.id}/projects`,
        { name: 'Checkout', description: 'Online payment flow and card tokenization' },
        adminToken,
    );
    const ledgerProject = await api(
        'POST',
        `/api/v1/solutions/${payments.id}/projects`,
        { name: 'Ledger', description: 'Double-entry settlement ledger and reconciliation' },
        adminToken,
    );
    const gatewayProject = await api(
        'POST',
        `/api/v1/solutions/${corePlatform.id}/projects`,
        { name: 'Gateway', description: 'Ingress routing, TLS termination and rate limiting' },
        adminToken,
    );

    // Repositories & Containers.
    const checkoutRepo = await api(
        'POST',
        '/api/v1/repositories',
        {
            url: 'https://git.example.test/payments/checkout-api.git',
            branch: 'main',
            name: 'checkout-api',
            httpsTokenId: gitTokenPrimary.id,
            tier: 'TIER_1_MISSION_CRITICAL',
            scanCron: '0 2 * * *',
        },
        adminToken,
    );
    const ledgerRepo = await api(
        'POST',
        '/api/v1/repositories',
        {
            url: 'https://git.example.test/payments/ledger-service.git',
            branch: 'main',
            name: 'ledger-service',
            httpsTokenId: gitTokenPrimary.id,
            tier: 'TIER_1_MISSION_CRITICAL',
            scanIntervalMinutes: 360,
        },
        adminToken,
    );
    const gatewayRepo = await api(
        'POST',
        '/api/v1/repositories',
        {
            url: 'ssh://git@git.example.test/platform/gateway-proxy.git',
            branch: 'main',
            name: 'gateway-proxy',
            sshKeyId: sshKey.id,
            tier: 'TIER_2_BUSINESS_OPERATIONAL',
        },
        adminToken,
    );
    const billingRepo = await api(
        'POST',
        '/api/v1/repositories',
        {
            url: 'https://git.example.test/payments/billing-worker.git',
            branch: 'release/2.x',
            name: 'billing-worker',
            subPath: 'services/worker',
            scanManualOnly: true,
            tier: 'TIER_3_INTERNAL',
        },
        adminToken,
    );
    const legacyRepo = await api(
        'POST',
        '/api/v1/repositories',
        {
            url: 'https://git.example.test/platform/legacy-adapter.git',
            branch: 'main',
            name: 'legacy-adapter',
            tier: 'TIER_3_INTERNAL',
        },
        adminToken,
    );

    const checkoutContainer = await api(
        'POST',
        '/api/v1/containers',
        {
            registry: 'registry.example.test',
            imageName: 'platform/checkout-api',
            tag: '2.4.1',
            tier: 'TIER_1_MISSION_CRITICAL',
            scanCron: '0 3 * * *',
        },
        adminToken,
    );
    const gatewayContainer = await api(
        'POST',
        '/api/v1/containers',
        {
            registry: 'registry.example.test',
            imageName: 'platform/gateway',
            tag: 'sha256:4a7d9f1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789ab',
            tier: 'TIER_2_BUSINESS_OPERATIONAL',
        },
        adminToken,
    );
    const workerContainer = await api(
        'POST',
        '/api/v1/containers',
        {
            registry: 'registry.example.test',
            imageName: 'platform/worker',
            tag: '0.9.3',
            tier: 'TIER_3_INTERNAL',
        },
        adminToken,
    );

    // File targets into projects.
    await api('PUT', `/api/v1/projects/${checkoutProject.id}/repositories/${checkoutRepo.id}`, null, adminToken);
    await api('PUT', `/api/v1/projects/${checkoutProject.id}/repositories/${billingRepo.id}`, null, adminToken);
    await api('PUT', `/api/v1/projects/${checkoutProject.id}/containers/${checkoutContainer.id}`, null, adminToken);
    await api('PUT', `/api/v1/projects/${checkoutProject.id}/containers/${workerContainer.id}`, null, adminToken);
    await api('PUT', `/api/v1/projects/${ledgerProject.id}/repositories/${ledgerRepo.id}`, null, adminToken);
    await api('PUT', `/api/v1/projects/${gatewayProject.id}/repositories/${gatewayRepo.id}`, null, adminToken);
    await api('PUT', `/api/v1/projects/${gatewayProject.id}/containers/${gatewayContainer.id}`, null, adminToken);

    // Certified scope targets.
    await api('PUT', `/api/v1/compliance/scope/repositories/${checkoutRepo.id}`, { inScope: true }, adminToken);
    await api('PUT', `/api/v1/compliance/scope/repositories/${ledgerRepo.id}`, { inScope: true }, adminToken);
    await api('PUT', `/api/v1/compliance/scope/repositories/${gatewayRepo.id}`, { inScope: true }, adminToken);
    await api('PUT', `/api/v1/compliance/scope/containers/${checkoutContainer.id}`, { inScope: true }, adminToken);

    // Teams & Grants.
    const paymentsTeam = await api(
        'POST',
        '/api/v1/teams',
        { name: 'Payments Engineering', description: 'Owns Checkout and Ledger services' },
        adminToken,
    );
    await api('PUT', `/api/v1/teams/${paymentsTeam.id}/members`, [championUser.id, devUser.id], adminToken);
    await api(
        'PUT',
        `/api/v1/teams/${paymentsTeam.id}/targets`,
        [
            { kind: 'project', id: checkoutProject.id },
            { kind: 'project', id: ledgerProject.id },
        ],
        adminToken,
    );
    await api('PUT', `/api/v1/teams/${paymentsTeam.id}/webhook`, { url: 'https://hooks.example.test/teams/payments' }, adminToken);

    const coreTeam = await api(
        'POST',
        '/api/v1/teams',
        { name: 'Platform Core', description: 'Gateway and runtime infrastructure' },
        adminToken,
    );
    await api('PUT', `/api/v1/teams/${coreTeam.id}/members`, [leadUser.id, devUser.id], adminToken);
    await api('PUT', `/api/v1/teams/${coreTeam.id}/targets`, [{ kind: 'project', id: gatewayProject.id }], adminToken);

    await api('PUT', `/api/v1/users/${devUser.id}/targets`, [{ kind: 'project', id: checkoutProject.id }], adminToken);

    // API keys.
    const ciGlobalKey = await api(
        'POST',
        '/api/v1/api-keys',
        { name: 'ci-estate-reader', scopes: ['read', 'export', 'sarif_import', 'report_import'] },
        adminToken,
    );
    const checkoutKey = await api(
        'POST',
        '/api/v1/api-keys',
        { name: 'checkout-pipeline', scopes: ['read', 'scan', 'export'], targetKind: 'REPOSITORY', targetId: checkoutRepo.id, expiresInDays: 90 },
        adminToken,
    );
    const expiredKey = await api(
        'POST',
        '/api/v1/api-keys',
        { name: 'old-ci-token', scopes: ['read', 'scan'], targetKind: 'REPOSITORY', targetId: ledgerRepo.id, expiresInDays: 1 },
        adminToken,
    );

    // Remote agents.
    const delegatedAgent = await api(
        'POST',
        '/api/v1/admin/agents',
        { name: 'eu-west-runner', description: 'Production Kubernetes runner (delegated)', credentialsMode: 'delegated', labels: 'eu-west,production', maxConcurrent: 4 },
        adminToken,
    );
    const localAgent = await api(
        'POST',
        '/api/v1/admin/agents',
        { name: 'dmz-local-agent', description: 'Air-gapped DMZ runner (local keys)', credentialsMode: 'local', labels: 'dmz', maxConcurrent: 2 },
        adminToken,
    );

    // Settings.
    const elevenDaysLater = new Date(Date.now() + 11 * 86_400_000).toISOString().slice(0, 10);
    await api(
        'PUT',
        '/api/v1/settings',
        {
            isms_scope_assets: '6',
            isms_scope_statement:
                'Customer payment processing services, ledger APIs and the core ingress gateway under ISO/IEC 27001:2022 and PCI-DSS v4.0.',
            sla_critical_days: '7',
            sla_high_days: '30',
            sla_medium_days: '90',
            sla_low_days: '0',
            ticket_provider: 'gitlab',
            ticket_base_url: 'https://gitlab.example.test',
            ticket_project: 'payments/security-backlog',
            ticket_labels: 'security,vectispire',
            ticket_allow_private_url: 'true',
            ticket_ca_pem: caPem,
            ticket_token_expires_on: elevenDaysLater,
            notification_slack_url: 'https://hooks.example.test/services/T000/B000/demo',
            notification_webhook_url: 'https://notify.example.test/vectispire',
        },
        adminToken,
    );
    await api('PUT', '/api/v1/settings/ticket-token', { token: 'glpat-demo-tracker-token-9999' }, adminToken);

    // SIEM config.
    await api(
        'PUT',
        '/api/v1/siem/config',
        {
            enabled: true,
            protocol: 'SYSLOG_TLS',
            endpoint: 'siem.example.test:6514',
            minSeverity: 'HIGH',
            tlsCaPem: caPem,
        },
        adminToken,
    );

    // Gate policies.
    await api(
        'PUT',
        '/api/v1/gate/policies/global',
        {
            failOnSeverity: 'high',
            failOnKev: true,
            fixableOnly: false,
            includeTriaged: false,
            includeAiReview: false,
            failOnUncoveredLanguages: false,
            includePlugins: true,
            note: 'Enforce KEV and high-severity gate across production services.',
        },
        adminToken,
    );
    await api(
        'PUT',
        `/api/v1/gate/policies/repository/${checkoutRepo.id}`,
        {
            failOnSeverity: 'critical',
            failOnKev: true,
            fixableOnly: false,
            includeTriaged: false,
            includeAiReview: false,
            failOnUncoveredLanguages: false,
            includePlugins: true,
            note: 'Transition window during payment gateway v2 upgrade.',
        },
        adminToken,
    );

    // License policy.
    await api(
        'PUT',
        '/api/v1/licenses/policy',
        {
            disallowedCategories: ['STRONG_COPYLEFT', 'FORBIDDEN'],
            explicitlyAllowedLicenses: ['MIT', 'Apache-2.0', 'BSD-3-Clause', 'ISC'],
            explicitlyDisallowedLicenses: ['AGPL-3.0-only'],
        },
        adminToken,
    );

    // Semgrep rule sets.
    const ruleFile1 = `rules:
  - id: java-sql-concatenation
    languages: [java]
    message: SQL query constructed by string concatenation.
    severity: ERROR
    pattern: $STMT.executeQuery("..." + $X)
    metadata:
      category: security
      cwe: "CWE-89"
      owasp:
        - "A03:2021 - Injection"
  - id: ts-missing-auth-guard
    languages: [typescript]
    message: Route handler registered without authentication middleware.
    severity: WARNING
    pattern: app.get($PATH, $HANDLER)
    metadata:
      category: security
      cwe: "CWE-306"
      owasp:
        - "A01:2021 - Broken Access Control"
`;
    const ruleFile2 = `rules:
  - id: go-insecure-tls-skip-verify
    languages: [go]
    message: TLS certificate verification disabled.
    severity: ERROR
    pattern: InsecureSkipVerify: true
    metadata:
      category: security
      cwe: "CWE-295"
      owasp:
        - "A02:2021 - Cryptographic Failures"
`;
    const baselineRules = await api(
        'POST',
        '/api/v1/rule-sets',
        {
            name: 'Payments Baseline Rules',
            files: [{ name: 'payments/security.yaml', content: ruleFile1 }],
            includeAuditRules: false,
            includeLowConfidenceRules: false,
        },
        adminToken,
    );
    await api(
        'POST',
        `/api/v1/rule-sets/${baselineRules.id}/activate`,
        { note: 'Baseline SAST rules for Java and TypeScript services', acceptLosing: 0 },
        adminToken,
    );
    await api(
        'POST',
        '/api/v1/rule-sets',
        {
            name: 'Extended TLS & Crypto Rules',
            files: [
                { name: 'payments/security.yaml', content: ruleFile1 },
                { name: 'platform/tls.yaml', content: ruleFile2 },
            ],
            includeAuditRules: false,
            includeLowConfidenceRules: false,
        },
        adminToken,
    );

    // SARIF & CI import sources (each declared source holds its own dedicated API key).
    const mkSourceKey = (name, scopes) =>
        api('POST', '/api/v1/api-keys', { name, scopes }, adminToken).then((r) => r.key.id);
    const trivyKeyId = ciGlobalKey.key.id;
    const jacocoKeyId = await mkSourceKey('ci-jacoco-coverage', ['report_import', 'read']);
    const junitKeyId = await mkSourceKey('ci-junit-tests', ['report_import', 'read']);
    const sbomKeyId = await mkSourceKey('ci-maven-sbom', ['report_import', 'read']);
    const banditKeyId = await mkSourceKey('ci-bandit-legacy', ['sarif_import', 'read']);

    const trivySource = await api(
        'POST',
        '/api/v1/sarif-sources',
        {
            slug: 'trivy-ci',
            name: 'Trivy CI scanner',
            apiKeyId: trivyKeyId,
            repositoryId: checkoutRepo.id,
            tools: ['Trivy'],
            kinds: ['sarif'],
        },
        adminToken,
    );
    const jacocoSource = await api(
        'POST',
        '/api/v1/sarif-sources',
        {
            slug: 'jacoco-ci',
            name: 'JaCoCo Coverage',
            apiKeyId: jacocoKeyId,
            projectId: checkoutProject.id,
            tools: [],
            kinds: ['coverage'],
        },
        adminToken,
    );
    const junitSource = await api(
        'POST',
        '/api/v1/sarif-sources',
        {
            slug: 'junit-ci',
            name: 'JUnit Test Suite',
            apiKeyId: junitKeyId,
            projectId: checkoutProject.id,
            tools: [],
            kinds: ['test_report'],
        },
        adminToken,
    );
    const sbomSource = await api(
        'POST',
        '/api/v1/sarif-sources',
        {
            slug: 'maven-sbom',
            name: 'Maven CycloneDX Build SBOM',
            apiKeyId: sbomKeyId,
            projectId: checkoutProject.id,
            tools: [],
            kinds: ['sbom'],
        },
        adminToken,
    );
    const disabledSource = await api(
        'POST',
        '/api/v1/sarif-sources',
        {
            slug: 'legacy-bandit',
            name: 'Legacy Bandit Pipeline',
            apiKeyId: banditKeyId,
            projectId: gatewayProject.id,
            tools: ['Bandit'],
            kinds: ['sarif'],
        },
        adminToken,
    );
    await api('PUT', `/api/v1/sarif-sources/${disabledSource.id}/enabled`, { enabled: false }, adminToken);

    // ASVS 5.0.0 L1 Checklist Template + Project Checklist.
    const xlsxBytes = readFileSync('/asvs/asvs-5.0.0-L1.xlsx');
    await api(
        'POST',
        '/api/v1/checklist-templates/asvs-5-l1/versions',
        xlsxBytes,
        leadToken,
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    );
    await api(
        'PUT',
        '/api/v1/checklist-templates/asvs-5-l1/versions/1/layout?revision=1',
        {
            sheet: 'ASVS 5.0.0 L1',
            columns: { id: 'A', domain: 'B', objective: 'C', control: 'D', answer: 'E', comment: 'F', kpi: 'G' },
            firstItemRow: 2,
            lastItemRow: 71,
            answers: { yes: 'Yes', no: 'No', notApplicable: 'Not applicable' },
        },
        leadToken,
    );
    await api('POST', '/api/v1/checklist-templates/asvs-5-l1/versions/1/publish', { revision: 2 }, cisoToken);

    const checklist = await api(
        'POST',
        `/api/v1/projects/${checkoutProject.id}/checklists`,
        { template: 'asvs-5-l1', version: 1 },
        leadToken,
    );

    const items = checklist.items ?? [];
    let edition = checklist.checklist?.edition ?? 1;
    for (let i = 0; i < Math.min(6, items.length); i++) {
        const value = i === 2 ? 'no' : i === 4 ? 'not_applicable' : 'yes';
        const comment =
            value === 'no'
                ? 'Input validation gap tracked under GITLAB-412.'
                : value === 'not_applicable'
                  ? 'Stateless service does not handle file uploads.'
                  : 'Verified during release review.';
        const ans = await api(
            'POST',
            `/api/v1/projects/${checkoutProject.id}/checklists/1/items/${items[i].id}/answers`,
            { value, comment, edition },
            leadToken,
        );
        edition = ans.checklist?.edition ?? edition + 1;
    }
    if (items[0]) {
        await api(
            'POST',
            `/api/v1/projects/${checkoutProject.id}/checklists/1/items/${items[0].id}/evidence/links`,
            {
                link: 'https://docs.example.test/payments/checkout-threat-model',
                performedOn: new Date(Date.now() - 5 * 86_400_000).toISOString(),
                edition,
            },
            leadToken,
        );
    }

    // SoA control declarations.
    const pastDue = new Date(Date.now() - 10 * 86_400_000).toISOString();
    const futureDue = new Date(Date.now() + 90 * 86_400_000).toISOString();
    await api(
        'PUT',
        '/api/v1/compliance/soa/NIS_2/NIS2-ART21-VULN',
        {
            applicability: 'APPLICABLE',
            implementation: 'IMPLEMENTED',
            evidenceSource: 'VECTISPIRE',
            owner: 'Claire Martin',
            reviewDueAt: futureDue,
        },
        cisoToken,
    );
    await api(
        'PUT',
        '/api/v1/compliance/soa/ISO_27001/ISO-A.8.8',
        {
            applicability: 'APPLICABLE',
            implementation: 'IMPLEMENTED',
            evidenceSource: 'VECTISPIRE',
            owner: 'Claire Martin',
            reviewDueAt: pastDue,
        },
        cisoToken,
    );
    await api(
        'PUT',
        '/api/v1/compliance/soa/DORA/DORA-ART09-ICT',
        {
            applicability: 'APPLICABLE',
            implementation: 'PARTIALLY_IMPLEMENTED',
            evidenceSource: 'BOTH',
            externalEvidence: 'Annual penetration test report (Q4)',
            owner: 'Marc Laurent',
            reviewDueAt: futureDue,
        },
        cisoToken,
    );
    await api(
        'PUT',
        '/api/v1/compliance/soa/EU_CRA/CRA-ART14-NOTIF',
        {
            applicability: 'EXCLUDED',
            justification: 'Internal payment backend not distributed as a commercial product with digital elements.',
            evidenceSource: 'EXTERNAL',
            externalEvidence: 'Scope register & architecture decision log (ADR-014)',
            owner: 'Marc Laurent',
        },
        cisoToken,
    );

    const context = {
        caPem,
        users: { adminId: 1, leadId: leadUser.id, cisoId: cisoUser.id, auditorId: auditorUser.id, championId: championUser.id, devId: devUser.id },
        solutions: { paymentsId: payments.id, corePlatformId: corePlatform.id },
        projects: { checkoutId: checkoutProject.id, ledgerId: ledgerProject.id, gatewayId: gatewayProject.id },
        repos: {
            checkoutId: checkoutRepo.id,
            ledgerId: ledgerRepo.id,
            gatewayId: gatewayRepo.id,
            billingId: billingRepo.id,
            legacyId: legacyRepo.id,
        },
        containers: {
            checkoutId: checkoutContainer.id,
            gatewayId: gatewayContainer.id,
            workerId: workerContainer.id,
        },
        keys: { ciGlobalId: ciGlobalKey.key.id, checkoutId: checkoutKey.key.id, expiredId: expiredKey.key.id },
        agents: { delegatedId: delegatedAgent.id, localId: localAgent.id },
        sources: { trivyId: trivySource.id, jacocoId: jacocoSource.id, junitId: junitSource.id, sbomId: sbomSource.id },
    };
    writeFileSync(CONTEXT_FILE, JSON.stringify(context, null, 2));
}

function runSql() {
    const ctx = JSON.parse(readFileSync(CONTEXT_FILE, 'utf8'));
    const encKey = required('ENCRYPTION_KEY');
    const syftLedger = readFileSync('/fixtures/build-sbom/syft-ledger.json', 'utf8');
    const cdxLedger = readFileSync('/fixtures/build-sbom/cyclonedx-maven-ledger.json', 'utf8');
    const cdxV1Obj = JSON.parse(cdxLedger);
    const cdxV2Obj = JSON.parse(cdxLedger);
    if (Array.isArray(cdxV2Obj.components) && cdxV2Obj.components.length > 0) {
        cdxV2Obj.components[0].version = '2.17.2';
        cdxV2Obj.components.push({
            type: 'library',
            name: 'openssl-native',
            version: '3.0.14',
            purl: 'pkg:generic/openssl-native@3.0.14',
            licenses: [{ license: { id: 'Apache-2.0' } }],
        });
    }
    const cdxV2 = JSON.stringify(cdxV2Obj);

    const lines = [];
    const emit = (s) => lines.push(s);
    // The mysql client reads its input as latin1 unless told otherwise: an em dash in the OWASP review then
    // reached the screen as "â€”". Every caller pipes this output into that client, so it says so itself.
    emit('SET NAMES utf8mb4;');

    // 1. Unreadable SSH key + expired API key + disabled integration.
    const unreadableId = randomUUID();
    emit(
        `INSERT INTO t_ssh_key (id, name, private_key, public_key, created_at) VALUES (${sqlStr(unreadableId)}, 'pre-rotation-archive-key', 'v2:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIUnreadableKey00000000000000000000000000 old@git.example.test', NOW(6) - INTERVAL 180 DAY);`,
    );
    emit(`UPDATE t_api_key SET expires_at = NOW(6) - INTERVAL 5 DAY WHERE id = ${sqlStr(ctx.keys.expiredId)};`);
    emit(
        `UPDATE t_integration SET enabled = b'0', updated_at = NOW(6) - INTERVAL 3 DAY, updated_by = 'admin' WHERE integration_key = 'siem.syslog_udp';`,
    );

    // 2. Agents: built-in embedded + online delegated + silent local.
    emit(
        `INSERT INTO t_agent (id, name, description, kind, labels, credentials_mode, enabled, max_concurrent, hostname, platform, version, contract_version, last_seen_at, created_at)
         VALUES ('00000000-0000-0000-0000-000000000001', 'built-in', 'Embedded control-plane worker', 'BUILTIN', NULL, 'delegated', b'1', 2, 'control-plane-01', 'linux/amd64', '2.0.0', '1', NOW(6) - INTERVAL 15 SECOND, NOW(6) - INTERVAL 30 DAY);`,
    );
    emit(
        `UPDATE t_agent SET hostname = 'runner-eu-west-1', platform = 'linux/amd64', version = '2.0.0', scanner_engine = 'docker', contract_version = '1', sealing_public_key = 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEeuWestDemoSealingKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==', signing_public_key = 'MCowBQYDK2VwAyEAeuWestDemoSigningKeyAAAAAAAAAAA=', sealing_key_generation = 2, last_seen_at = NOW(6) - INTERVAL 12 SECOND WHERE id = ${sqlStr(ctx.agents.delegatedId)};`,
    );
    emit(
        `UPDATE t_agent SET hostname = 'dmz-scanner-02', platform = 'linux/amd64', version = '2.0.0', scanner_engine = 'kubernetes', contract_version = '1', last_seen_at = NOW(6) - INTERVAL 4 HOUR WHERE id = ${sqlStr(ctx.agents.localId)};`,
    );

    // 3. Scanner & Report plugins.
    const plugSemgrepDigest = 'a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef1';
    const plugNetDigest = 'b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef102';
    const plugWaivedDigest = 'c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef10203';

    const m1 = JSON.stringify({
        id: 'house-java-rules',
        name: 'House Java Rules',
        image: 'registry.example.test/plugins/house-java@sha256:1111111111111111111111111111111111111111111111111111111111111111',
        languages: ['java'],
        arguments: ['scan', '/target', '/out/sarif.json'],
        output: 'sarif.json',
        exit_codes: [0, 1],
        network: false,
        schema_version: '1',
        signature: {
            identity: 'https://github.com/example/plugins/.github/workflows/release.yml@refs/tags/v1.4.0',
            issuer: 'https://token.actions.githubusercontent.com',
        },
    });
    const m2 = JSON.stringify({
        id: 'license-enricher',
        name: 'Internal License Enricher',
        image: 'registry.example.test/plugins/license-enricher@sha256:2222222222222222222222222222222222222222222222222222222222222222',
        languages: ['java', 'typescript'],
        arguments: ['enrich', '/target', '/out/sarif.json'],
        output: 'sarif.json',
        exit_codes: [0],
        network: true,
        network_justification: 'Queries internal artifact metadata mirror on LAN',
        schema_version: '1',
        signature: {
            identity: 'https://ci.example.test/plugins/license-enricher@refs/tags/v2.1.0',
            issuer: 'https://ci.example.test/oidc',
        },
    });
    const m3 = JSON.stringify({
        id: 'legacy-python-audit',
        name: 'Legacy Python Audit',
        image: 'registry.example.test/plugins/python-audit@sha256:3333333333333333333333333333333333333333333333333333333333333333',
        languages: ['python'],
        arguments: ['/target', '/out/sarif.json'],
        output: 'sarif.json',
        exit_codes: [0, 1],
        network: false,
        schema_version: '1',
    });
    emit(
        `INSERT INTO t_plugin (id, name, manifest_digest, enabled, created_at, created_by, updated_at, updated_by, unsigned_waiver, unsigned_waived_by, unsigned_waived_at) VALUES
         ('house-java-rules', 'House Java Rules', ${sqlStr(plugSemgrepDigest)}, b'1', NOW(6) - INTERVAL 20 DAY, 'admin', NOW(6) - INTERVAL 2 DAY, 'admin', NULL, NULL, NULL),
         ('license-enricher', 'Internal License Enricher', ${sqlStr(plugNetDigest)}, b'1', NOW(6) - INTERVAL 15 DAY, 'admin', NOW(6) - INTERVAL 1 DAY, 'admin', NULL, NULL, NULL),
         ('legacy-python-audit', 'Legacy Python Audit', ${sqlStr(plugWaivedDigest)}, b'0', NOW(6) - INTERVAL 40 DAY, 'admin', NOW(6) - INTERVAL 10 DAY, 'admin', 'Internal build predates cosign migration; scheduled for replacement in Q1.', 'admin', NOW(6) - INTERVAL 10 DAY);`,
    );
    emit(
        `INSERT INTO t_plugin_manifest (digest, plugin_id, manifest, created_at) VALUES
         (${sqlStr(plugSemgrepDigest)}, 'house-java-rules', ${sqlStr(m1)}, NOW(6) - INTERVAL 20 DAY),
         (${sqlStr(plugNetDigest)}, 'license-enricher', ${sqlStr(m2)}, NOW(6) - INTERVAL 15 DAY),
         (${sqlStr(plugWaivedDigest)}, 'legacy-python-audit', ${sqlStr(m3)}, NOW(6) - INTERVAL 40 DAY);`,
    );
    emit(
        `INSERT INTO t_plugin_activation (plugin_id, project_id, activated_at, activated_by) VALUES
         ('house-java-rules', ${ctx.projects.checkoutId}, NOW(6) - INTERVAL 10 DAY, 'lead'),
         ('license-enricher', ${ctx.projects.checkoutId}, NOW(6) - INTERVAL 10 DAY, 'lead');`,
    );

    // Report plugins.
    const rDigestApproved = '5e1d000000000000000000000000000000000000000000000000000000000001';
    const rDigestPending = '5e1d000000000000000000000000000000000000000000000000000000000002';
    const rDigestDraft = '6f2e000000000000000000000000000000000000000000000000000000000001';
    const rm1 = JSON.stringify({
        id: 'quarterly-summary',
        name: 'Quarterly risk summary',
        image: 'registry.example.test/reports/quarterly-summary@sha256:4444444444444444444444444444444444444444444444444444444444444444',
        export_schema: 1,
        arguments: ['--in', '{input}', '--out', '{output}'],
        output: 'quarterly-summary.pdf',
        media_type: 'application/pdf',
        max_output_bytes: 10485760,
        timeout_seconds: 120,
        signature: {
            identity: 'https://ci.example.test/reports/quarterly@refs/tags/v1.0.0',
            issuer: 'https://ci.example.test/oidc',
        },
    });
    const rm2 = JSON.stringify({
        id: 'quarterly-summary',
        name: 'Quarterly risk summary',
        image: 'registry.example.test/reports/quarterly-summary@sha256:5555555555555555555555555555555555555555555555555555555555555555',
        export_schema: 1,
        arguments: ['--in', '{input}', '--out', '{output}'],
        output: 'quarterly-summary.pdf',
        media_type: 'application/pdf',
        max_output_bytes: 10485760,
        timeout_seconds: 120,
        signature: {
            identity: 'https://ci.example.test/reports/quarterly@refs/tags/v1.1.0',
            issuer: 'https://ci.example.test/oidc',
        },
    });
    const rm3 = JSON.stringify({
        id: 'board-xlsx',
        name: 'Board spreadsheet',
        image: 'registry.example.test/reports/board-xlsx@sha256:6666666666666666666666666666666666666666666666666666666666666666',
        export_schema: 1,
        arguments: ['{input}', '{output}'],
        output: 'board.xlsx',
        media_type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        max_output_bytes: 10485760,
        timeout_seconds: 120,
        signature: {
            identity: 'https://ci.example.test/reports/board@refs/tags/v0.4.0',
            issuer: 'https://ci.example.test/oidc',
        },
    });
    emit(
        `INSERT INTO t_report_plugin (id, name, approved_digest, pending_digest, enabled, revision, created_at, created_by, updated_at, updated_by) VALUES
         ('quarterly-summary', 'Quarterly risk summary', ${sqlStr(rDigestApproved)}, ${sqlStr(rDigestPending)}, b'1', 1, NOW(6) - INTERVAL 14 DAY, 'admin', NOW(6) - INTERVAL 1 DAY, 'admin'),
         ('board-xlsx', 'Board spreadsheet', NULL, ${sqlStr(rDigestDraft)}, b'0', 0, NOW(6) - INTERVAL 2 DAY, 'admin', NOW(6) - INTERVAL 2 DAY, 'admin');`,
    );
    emit(
        `INSERT INTO t_report_plugin_manifest (digest, plugin_id, manifest, status, registered_at, registered_by, registered_by_id, approved_at, approved_by, approved_by_id, approval_four_eyes) VALUES
         (${sqlStr(rDigestApproved)}, 'quarterly-summary', ${sqlStr(rm1)}, 'approved', NOW(6) - INTERVAL 14 DAY, 'admin', ${ctx.users.adminId}, NOW(6) - INTERVAL 13 DAY, 'ciso', ${ctx.users.cisoId}, b'1'),
         (${sqlStr(rDigestPending)}, 'quarterly-summary', ${sqlStr(rm2)}, 'pending_approval', NOW(6) - INTERVAL 1 DAY, 'admin', ${ctx.users.adminId}, NULL, NULL, NULL, NULL),
         (${sqlStr(rDigestDraft)}, 'board-xlsx', ${sqlStr(rm3)}, 'pending_approval', NOW(6) - INTERVAL 2 DAY, 'admin', ${ctx.users.adminId}, NULL, NULL, NULL, NULL);`,
    );
    emit(
        `INSERT INTO t_report_plugin_activation (plugin_id, project_id, activated_at, activated_by) VALUES
         ('quarterly-summary', ${ctx.projects.checkoutId}, NOW(6) - INTERVAL 10 DAY, 'ciso');`,
    );

    // Report runs on Checkout (one produced with document, one failed with reason).
    const dummyPdf = Buffer.from('%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n');
    const dummyPdfSha = createHash('sha256').update(dummyPdf).digest('hex');
    emit(
        `INSERT INTO t_report_run (id, project_id, project_name, plugin_id, state, reason, detail, requested_at, requested_by, requested_by_id, requester_locale, started_at, exported_at, finished_at, manifest_digest, image_digest, signer_identity, signer_issuer, export_schema_version, export_sha256, export_size, exit_code, output_size, output_sha256, product_version, output_media_type) VALUES
         (101, ${ctx.projects.checkoutId}, 'Checkout', 'quarterly-summary', 'produced', NULL, NULL, NOW(6) - INTERVAL 2 DAY, 'lead', ${ctx.users.leadId}, 'en', NOW(6) - INTERVAL 2 DAY, NOW(6) - INTERVAL 2 DAY, NOW(6) - INTERVAL 2 DAY + INTERVAL 18 SECOND, ${sqlStr(rDigestApproved)}, 'sha256:4444444444444444444444444444444444444444444444444444444444444444', 'https://ci.example.test/reports/quarterly@refs/tags/v1.0.0', 'https://ci.example.test/oidc', '1', ${sqlStr(dummyPdfSha)}, 14200, 0, ${dummyPdf.length}, ${sqlStr(dummyPdfSha)}, '2.0.0', 'application/pdf'),
         (102, ${ctx.projects.checkoutId}, 'Checkout', 'quarterly-summary', 'failed', 'timeout', 'Container exceeded 120s timeout while rendering PDF', NOW(6) - INTERVAL 5 DAY, 'champion', ${ctx.users.championId}, 'fr', NOW(6) - INTERVAL 5 DAY, NOW(6) - INTERVAL 5 DAY, NOW(6) - INTERVAL 5 DAY + INTERVAL 120 SECOND, ${sqlStr(rDigestApproved)}, 'sha256:4444444444444444444444444444444444444444444444444444444444444444', 'https://ci.example.test/reports/quarterly@refs/tags/v1.0.0', 'https://ci.example.test/oidc', '1', ${sqlStr(dummyPdfSha)}, 13900, 124, NULL, NULL, '2.0.0', 'application/pdf');`,
    );
    emit(
        `INSERT INTO t_report_document (run_id, content, sha256, size_bytes, created_at) VALUES (101, 0x${dummyPdf.toString('hex')}, ${sqlStr(dummyPdfSha)}, ${dummyPdf.length}, NOW(6) - INTERVAL 2 DAY);`,
    );

    // 4. Scans (explicit IDs starting at 1001 so all references are deterministic).
    const pluginSteps1 = JSON.stringify([
        { pluginId: 'house-java-rules', manifestDigest: plugSemgrepDigest, state: 'produced', findings: 2 },
        { pluginId: 'legacy-python-audit', manifestDigest: plugWaivedDigest, state: 'not_applicable', languages: ['python'] },
    ]);
    const pluginSteps2 = JSON.stringify([
        { pluginId: 'house-java-rules', manifestDigest: plugSemgrepDigest, state: 'produced', findings: 1 },
    ]);

    emit(
        `INSERT INTO t_scan (id, repo_id, container_id, branch, status, sbom, duration_ms, findings_count, new_issues_count, resolved_issues_count, error, created_at, version, project_type, attempts, plugin_steps, examined_types, detected_languages, sast_languages, scanned_commit, scanned_image_digest, evidence_reported) VALUES
         (1001, ${ctx.repos.checkoutId}, NULL, 'main', 'completed', ${sqlStr(cdxLedger)}, 38400, 9, 4, 2, NULL, NOW(6) - INTERVAL 14 DAY, '2.3.9', 'java/maven', 1, ${sqlStr(pluginSteps2)}, 'vulnerability,secret,iac,sast,eol,license', 'java,typescript', 'java,typescript', '7a4c91b2e0f3d18a9c4b112233445566778899aa', NULL, b'1'),
         (1002, ${ctx.repos.checkoutId}, NULL, 'main', 'completed', ${sqlStr(cdxV2)}, 42150, 11, 3, 1, NULL, NOW(6) - INTERVAL 2 HOUR, '2.4.1', 'java/maven', 1, ${sqlStr(pluginSteps1)}, 'vulnerability,secret,iac,sast,eol,license', 'java,typescript', 'java,typescript', '9f2e44a1c8d7b6543210fedcba9876543210abcd', NULL, b'1'),
         (1003, ${ctx.repos.ledgerId}, NULL, 'main', 'completed', ${sqlStr(syftLedger)}, 29100, 4, 1, 1, NULL, NOW(6) - INTERVAL 3 DAY, '1.8.0', 'java/maven', 1, NULL, 'vulnerability,secret,sast,eol,license', 'java', 'java', '3c8b72e1f0a9d8c7b6a543210987654321fedcba', NULL, b'1'),
         (1004, ${ctx.repos.gatewayId}, NULL, 'main', 'completed', ${sqlStr(syftLedger)}, 18900, 2, 0, 2, NULL, NOW(6) - INTERVAL 40 DAY, '1.12.0', 'go', 1, NULL, 'vulnerability,sast,eol,license', 'go', 'go', '11223344556677889900aabbccddeeff00112233', NULL, b'1'),
         (1005, ${ctx.repos.gatewayId}, NULL, 'main', 'failed', NULL, 4200, 0, 0, 0, 'gitleaks step exited with status 2: timeout reading tree', NOW(6) - INTERVAL 1 DAY, NULL, 'go', 3, NULL, 'vulnerability', 'go', NULL, '44556677889900aabbccddeeff00112233445566', NULL, b'1'),
         (1006, NULL, ${ctx.containers.checkoutId}, '', 'completed', ${sqlStr(syftLedger)}, 24600, 3, 1, 0, NULL, NOW(6) - INTERVAL 3 HOUR, '2.4.1', 'container', 1, NULL, 'vulnerability,eol,license', NULL, NULL, NULL, 'sha256:7d8e9f0a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789', b'1'),
         (1007, NULL, ${ctx.containers.gatewayId}, '', 'completed', ${sqlStr(syftLedger)}, 19500, 0, 0, 1, NULL, NOW(6) - INTERVAL 1 DAY, '1.12.0', 'container', 1, NULL, 'vulnerability,eol,license', NULL, NULL, NULL, 'sha256:4a7d9f1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789ab', b'1'),
         (1008, NULL, ${ctx.containers.workerId}, '', 'failed', NULL, 2100, 0, 0, 0, 'manifest for registry.example.test/platform/worker:0.9.3 not found', NOW(6) - INTERVAL 6 HOUR, NULL, 'container', 3, NULL, NULL, NULL, NULL, NULL, NULL, b'0'),
         (1009, ${ctx.repos.billingId}, NULL, 'release/2.x', 'pending', NULL, NULL, 0, 0, 0, NULL, NOW(6) - INTERVAL 4 MINUTE, NULL, NULL, 1, NULL, NULL, NULL, NULL, NULL, NULL, b'0'),
         (1010, ${ctx.repos.ledgerId}, NULL, 'main', 'pending', NULL, NULL, 0, 0, 0, 'temporary connection reset during clone', NOW(6) - INTERVAL 8 MINUTE, NULL, NULL, 1, NULL, NULL, NULL, NULL, NULL, NULL, b'0');`,
    );
    emit(`UPDATE t_scan SET not_before = NOW(6) + INTERVAL 3 MINUTE WHERE id = 1010;`);

    // Scan evidence for scan 1002 (provenance). No output is written to the document store here, so each run
    // says why: a run without a reason reads as kept, and the issue page then offers an output it cannot fetch.
    const noOutput = sqlStr('demo data: no output recorded');
    const evDigest = 'sha256:8899aabbccddeeff00112233445566778899aabbccddeeff0011223344556677';
    emit(
        `INSERT INTO t_scan_evidence (scan_id, tool, image_ref, image_digest, tool_version, started_at, ended_at, exit_code, details, raw_absent_reason) VALUES
         (1002, 'syft', 'anchore/syft:v1.38.0', ${sqlStr(evDigest)}, '1.38.0', NOW(6) - INTERVAL 2 HOUR, NOW(6) - INTERVAL 2 HOUR + INTERVAL 8 SECOND, 0, '{}', ${sqlStr("Kept as the scan's SBOM, not stored twice.")}),
         (1002, 'grype', 'anchore/grype:v0.104.0', ${sqlStr(evDigest)}, '0.104.0', NOW(6) - INTERVAL 2 HOUR + INTERVAL 8 SECOND, NOW(6) - INTERVAL 2 HOUR + INTERVAL 16 SECOND, 0, '{"database":{"status":{"built":"2026-12-14T02:00:00Z","schemaVersion":"v6.1.3","valid":true},"providers":{"debian":{"captured":"2026-12-14T00:21:33Z","input":"xxh64:8bc35fb927e1df3f"},"github":{"captured":"2026-12-14T00:21:05Z","input":"xxh64:f5249c3095321c9f"},"nvd":{"captured":"2026-12-14T00:21:16Z","input":"xxh64:660c57a01058789a"}}},"databaseGeneration":"1765677600000-0a1b2c3d"}', ${noOutput}),
         (1002, 'gitleaks', 'zricethezav/gitleaks:v8.30.1', ${sqlStr(evDigest)}, '8.30.1', NOW(6) - INTERVAL 2 HOUR + INTERVAL 16 SECOND, NOW(6) - INTERVAL 2 HOUR + INTERVAL 21 SECOND, 0, '{"configSha256":"30978717e2b6a12646c40ac30eba30af1ac29b3bb3587522597bfc2aa7341680","redactedFields":["Match","Secret"]}', ${noOutput}),
         (1002, 'semgrep', 'semgrep/semgrep:1.145.0', ${sqlStr(evDigest)}, '1.145.0', NOW(6) - INTERVAL 2 HOUR + INTERVAL 21 SECOND, NOW(6) - INTERVAL 2 HOUR + INTERVAL 36 SECOND, 0, '{"rulesHash":"6d6bac3eec0d4a0ed9f9bec8edb36db2e93ca36668656fb5857dd436d14a6ae3","ruleTreeFiles":1223}', ${noOutput}),
         (1002, 'checkov', 'bridgecrew/checkov:3.2.500', ${sqlStr(evDigest)}, '3.2.500', NOW(6) - INTERVAL 2 HOUR + INTERVAL 36 SECOND, NOW(6) - INTERVAL 2 HOUR + INTERVAL 42 SECOND, 0, '{"redactedFields":["**.code_block"]}', ${noOutput});`,
    );

    // 5. Components (for inventory, blast radius, and licenses).
    emit(
        `INSERT INTO t_component (scan_id, name, version, purl, type, is_direct, repo_id, container_id, scan_created_at, origin, declared_license) VALUES
         (1002, 'jackson-databind', '2.17.2', 'pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.2', 'library', b'1', ${ctx.repos.checkoutId}, NULL, NOW(6) - INTERVAL 2 HOUR, 'both', 'Apache-2.0'),
         (1002, 'log4j-core', '2.14.1', 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', 'library', b'1', ${ctx.repos.checkoutId}, NULL, NOW(6) - INTERVAL 2 HOUR, 'build', 'Apache-2.0'),
         (1002, 'lodash', '4.17.20', 'pkg:npm/lodash@4.17.20', 'library', b'0', ${ctx.repos.checkoutId}, NULL, NOW(6) - INTERVAL 2 HOUR, 'scanner', 'MIT'),
         (1002, 'pdf-writer-ext', '1.2.0', 'pkg:npm/pdf-writer-ext@1.2.0', 'library', b'0', ${ctx.repos.checkoutId}, NULL, NOW(6) - INTERVAL 2 HOUR, 'scanner', 'AGPL-3.0-only'),
         (1002, 'mariadb-connector', '3.3.0', 'pkg:maven/org.mariadb.jdbc/mariadb-java-client@3.3.0', 'library', b'1', ${ctx.repos.checkoutId}, NULL, NOW(6) - INTERVAL 2 HOUR, 'both', 'LGPL-2.1-only'),
         (1003, 'jackson-databind', '2.17.2', 'pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.2', 'library', b'1', ${ctx.repos.ledgerId}, NULL, NOW(6) - INTERVAL 3 DAY, 'scanner', 'Apache-2.0'),
         (1003, 'log4j-core', '2.14.1', 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', 'library', b'0', ${ctx.repos.ledgerId}, NULL, NOW(6) - INTERVAL 3 DAY, 'scanner', 'Apache-2.0'),
         (1006, 'jackson-databind', '2.17.2', 'pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.2', 'library', b'1', NULL, ${ctx.containers.checkoutId}, NOW(6) - INTERVAL 3 HOUR, 'scanner', 'Apache-2.0'),
         (1006, 'openssl', '3.0.11', 'pkg:deb/debian/openssl@3.0.11-1~deb12u2', 'library', b'1', NULL, ${ctx.containers.checkoutId}, NOW(6) - INTERVAL 3 HOUR, 'scanner', 'Apache-2.0'),
         (1006, 'debian', '11', 'pkg:os/debian@11', 'operating-system', b'1', NULL, ${ctx.containers.checkoutId}, NOW(6) - INTERVAL 3 HOUR, 'scanner', NULL),
         (1007, 'alpine-baselayout', '3.4.3', 'pkg:apk/alpine/alpine-baselayout@3.4.3', 'library', b'1', NULL, ${ctx.containers.gatewayId}, NOW(6) - INTERVAL 1 DAY, 'scanner', 'GPL-2.0-only');`,
    );

    // 6. Threat Intel (KEV + EPSS).
    emit(
        `INSERT INTO t_threat_intel_sync (id, last_synced_at, cve_count, kev_count, status, kev_catalog_version, kev_released_at, last_attempt_at, epss_status, epss_synced_at, epss_model_version, epss_score_date, epss_count, epss_generation, epss_attempt_at)
         VALUES (1, NOW(6) - INTERVAL 2 HOUR, 241800, 1245, 'SYNCED', '2026.12.14', NOW(6) - INTERVAL 10 HOUR, NOW(6) - INTERVAL 2 HOUR, 'SYNCED', NOW(6) - INTERVAL 4 HOUR, 'v2025.03.14', NOW(6) - INTERVAL 1 DAY, 241800, 1, NOW(6) - INTERVAL 4 HOUR)
         ON DUPLICATE KEY UPDATE status = VALUES(status), last_synced_at = VALUES(last_synced_at), cve_count = VALUES(cve_count), kev_count = VALUES(kev_count), kev_catalog_version = VALUES(kev_catalog_version), kev_released_at = VALUES(kev_released_at), epss_status = VALUES(epss_status), epss_synced_at = VALUES(epss_synced_at), epss_model_version = VALUES(epss_model_version), epss_score_date = VALUES(epss_score_date), epss_count = VALUES(epss_count), epss_generation = VALUES(epss_generation);`,
    );
    emit(
        `INSERT INTO t_threat_intel_feed (cve_id, is_kev, date_added, updated_at) VALUES
         ('CVE-2021-44228', 1, NOW(6) - INTERVAL 1000 DAY, NOW(6)),
         ('CVE-2024-3094', 1, NOW(6) - INTERVAL 300 DAY, NOW(6))
         ON DUPLICATE KEY UPDATE is_kev = VALUES(is_kev);`,
    );
    emit(
        `INSERT INTO t_epss_score (generation, cve_id, score, percentile) VALUES
         (1, 'CVE-2021-44228', 0.975, 0.9999),
         (1, 'CVE-2024-3094', 0.892, 0.994),
         (1, 'CVE-2021-23337', 0.641, 0.972),
         (1, 'CVE-2023-35116', 0.145, 0.780),
         (1, 'CVE-2024-5535', 0.042, 0.510);`,
    );

    // 7. Standing triage rules (one active, one pending_approval, one retired).
    emit(
        `INSERT INTO t_triage_rule (id, state, finding_type, identifier, path_glob, tool, repository_id, project_id, status, justification, comment, expires_at, proposed_by, proposed_by_id, proposed_at, approved_by, approved_at, approval, revision) VALUES
         (201, 'active', 'secret', NULL, 'src/test/**', 'gitleaks', ${ctx.repos.checkoutId}, NULL, 'not_affected', 'vulnerable_code_not_in_execute_path', 'Dummy test fixtures excluded from production artifacts.', NOW(6) + INTERVAL 180 DAY, 'champion', ${ctx.users.championId}, NOW(6) - INTERVAL 20 DAY, 'lead', ${ctx.users.leadId ? 'NOW(6) - INTERVAL 19 DAY' : 'NOW(6) - INTERVAL 19 DAY'}, 'four_eyes', 1),
         (202, 'pending_approval', 'iac', 'CKV_DOCKER_2', 'infra/dev/**', 'checkov', NULL, ${ctx.projects.checkoutId}, 'will_not_fix', NULL, 'Local developer compose healthcheck not required in dev image.', NOW(6) + INTERVAL 90 DAY, 'champion', ${ctx.users.championId}, NOW(6) - INTERVAL 1 DAY, NULL, NULL, NULL, 0),
         (203, 'retired', 'sast', 'ts-missing-auth-guard', 'src/health/**', 'semgrep', ${ctx.repos.checkoutId}, NULL, 'not_affected', 'inline_mitigations_already_exist', 'Replaced by explicit gateway route configuration.', NOW(6) + INTERVAL 60 DAY, 'developer', ${ctx.users.devId}, NOW(6) - INTERVAL 45 DAY, 'lead', NOW(6) - INTERVAL 44 DAY, 'four_eyes', 2);`,
    );

    // 8. Issues & Findings (every severity, every type, open, resolved, exceptions, pending approval, ticketed).
    const fp = (s) => createHash('sha256').update(s).digest('hex');
    emit(
        `INSERT INTO t_issue (id, repo_id, container_id, fingerprint, type, identifier, package_name, package_version, purl, file_path, line, source, severity, epss_score, is_kev, cvss_score, cvss_vector, fix_state, fix_versions, link, description, state, first_seen_at, last_seen_at, resolved_at, first_seen_scan_id, last_seen_scan_id, times_seen, triage_status, triage_justification, triage_comment, triaged_by, triaged_at, triage_expires_at, triage_requested_by, triage_requested_at, triage_approved_by, triage_approved_at, triage_approval, triage_requested_status, is_direct_dependency, ticket_ref, ticket_url, owasp_category, tool, tool_name, tool_version, resolution_seconds, suppressed_in_source, triage_rule_id) VALUES
         (5001, ${ctx.repos.checkoutId}, NULL, ${sqlStr(fp('issue-5001'))}, 'vulnerability', 'CVE-2021-44228', 'log4j-core', '2.14.1', 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', 'pom.xml', 48, 'grype', 'critical', 0.975, b'1', 10.0, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 'fixed', '2.17.1', 'https://nvd.nist.gov/vuln/detail/CVE-2021-44228', 'Apache Log4j2 JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints.', 'open', NOW(6) - INTERVAL 14 DAY, NOW(6) - INTERVAL 2 HOUR, NULL, 1001, 1002, 2, 'under_review', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, b'1', 'GITLAB-412', 'https://gitlab.example.test/payments/security-backlog/-/issues/412', 'A06', 'grype', 'Grype', '0.104.0', NULL, NULL, NULL),
         (5002, ${ctx.repos.checkoutId}, NULL, ${sqlStr(fp('issue-5002'))}, 'vulnerability', 'CVE-2021-23337', 'lodash', '4.17.20', 'pkg:npm/lodash@4.17.20', 'web/package-lock.json', 1120, 'grype', 'high', 0.641, b'0', 7.2, 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H', 'fixed', '4.17.21', 'https://nvd.nist.gov/vuln/detail/CVE-2021-23337', 'Command injection in lodash template function via variable property.', 'open', NOW(6) - INTERVAL 40 DAY, NOW(6) - INTERVAL 2 HOUR, NULL, 1001, 1002, 2, 'under_review', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, b'0', NULL, NULL, 'A06', 'grype', 'Grype', '0.104.0', NULL, NULL, NULL),
         (5003, ${ctx.repos.checkoutId}, NULL, ${sqlStr(fp('issue-5003'))}, 'secret', 'stripe-access-token', NULL, NULL, NULL, 'src/config/payments.ts', 19, 'gitleaks', 'critical', NULL, b'0', NULL, NULL, NULL, NULL, NULL, 'Stripe API key pattern detected in payment configuration file.', 'open', NOW(6) - INTERVAL 2 HOUR, NOW(6) - INTERVAL 2 HOUR, NULL, 1002, 1002, 1, 'pending_approval', 'vulnerable_code_not_in_execute_path', 'Sandbox test token used only in integration harness; awaiting rotation.', 'champion', NOW(6) - INTERVAL 1 HOUR, NOW(6) + INTERVAL 30 DAY, 'champion', NOW(6) - INTERVAL 1 HOUR, NULL, NULL, NULL, 'not_affected', NULL, NULL, NULL, 'A02', 'gitleaks', 'Gitleaks', '8.30.1', NULL, 'gitleaks:allow', NULL),
         (5004, ${ctx.repos.checkoutId}, NULL, ${sqlStr(fp('issue-5004'))}, 'sast', 'java-sql-concatenation', NULL, NULL, NULL, 'src/main/java/com/example/checkout/OrderRepository.java', 84, 'semgrep', 'high', NULL, b'0', NULL, NULL, NULL, NULL, NULL, 'SQL query constructed by string concatenation in OrderRepository.', 'open', NOW(6) - INTERVAL 14 DAY, NOW(6) - INTERVAL 2 HOUR, NULL, 1001, 1002, 2, 'under_review', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'A03', 'semgrep', 'Semgrep', '1.145.0', NULL, NULL, NULL),
         (5005, ${ctx.repos.checkoutId}, NULL, ${sqlStr(fp('issue-5005'))}, 'iac', 'CKV_AWS_20', NULL, NULL, NULL, 'infra/s3.tf', 12, 'checkov', 'medium', NULL, b'0', NULL, NULL, NULL, NULL, NULL, 'S3 Bucket has an ACL defined which allows public READ access.', 'open', NOW(6) - INTERVAL 14 DAY, NOW(6) - INTERVAL 2 HOUR, NULL, 1001, 1002, 2, 'will_not_fix', NULL, 'Public static assets bucket for checkout receipt logos; reviewed quarterly.', 'lead', NOW(6) - INTERVAL 10 DAY, NOW(6) + INTERVAL 80 DAY, 'champion', NOW(6) - INTERVAL 11 DAY, 'lead', NOW(6) - INTERVAL 10 DAY, 'four_eyes', NULL, NULL, NULL, NULL, 'A05', 'checkov', 'Checkov', '3.2.500', NULL, NULL, NULL),
         (5006, ${ctx.repos.checkoutId}, NULL, ${sqlStr(fp('issue-5006'))}, 'license', 'AGPL-3.0-only', 'pdf-writer-ext', '1.2.0', 'pkg:npm/pdf-writer-ext@1.2.0', 'web/package.json', 34, 'syft', 'medium', NULL, b'0', NULL, NULL, NULL, NULL, NULL, 'Disallowed license AGPL-3.0-only on commercial service dependency.', 'open', NOW(6) - INTERVAL 2 HOUR, NOW(6) - INTERVAL 2 HOUR, NULL, 1002, 1002, 1, 'pending_approval', NULL, 'Exception requested while migrating to Apache-2.0 renderer.', 'developer', NOW(6) - INTERVAL 90 MINUTE, NOW(6) + INTERVAL 45 DAY, 'developer', NOW(6) - INTERVAL 90 MINUTE, NULL, NULL, NULL, 'will_not_fix', b'0', NULL, NULL, NULL, 'syft', 'Syft', '1.38.0', NULL, NULL, NULL),
         (5007, ${ctx.repos.checkoutId}, NULL, ${sqlStr(fp('issue-5007'))}, 'quality', 'java-redundant-cast', NULL, NULL, NULL, 'src/main/java/com/example/checkout/PaymentMapper.java', 31, 'semgrep', 'low', NULL, b'0', NULL, NULL, NULL, NULL, NULL, 'Redundant explicit cast can be simplified.', 'open', NOW(6) - INTERVAL 14 DAY, NOW(6) - INTERVAL 2 HOUR, NULL, 1001, 1002, 2, 'under_review', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'semgrep', 'Semgrep', '1.145.0', NULL, NULL, NULL),
         (5008, ${ctx.repos.checkoutId}, NULL, ${sqlStr(fp('issue-5008'))}, 'quality', 'ts-unused-import', NULL, NULL, NULL, 'web/src/components/CartSummary.tsx', 4, 'semgrep', 'negligible', NULL, b'0', NULL, NULL, NULL, NULL, NULL, 'Unused helper import in CartSummary.tsx.', 'open', NOW(6) - INTERVAL 2 HOUR, NOW(6) - INTERVAL 2 HOUR, NULL, 1002, 1002, 1, 'under_review', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'semgrep', 'Semgrep', '1.145.0', NULL, NULL, NULL),
         (5009, ${ctx.repos.checkoutId}, NULL, ${sqlStr(fp('issue-5009'))}, 'vulnerability', 'CVE-2023-35116', 'jackson-databind', '2.17.2', 'pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.2', 'pom.xml', 62, 'trivy', 'low', 0.145, b'0', 4.3, NULL, 'not_fixed', NULL, NULL, 'Low-severity deserialization edge case reported by CI Trivy SARIF.', 'open', NOW(6) - INTERVAL 10 DAY, NOW(6) - INTERVAL 2 HOUR, NULL, 1001, 1002, 2, 'not_affected', 'vulnerable_code_not_in_execute_path', 'Default typing disabled across all ObjectMapper beans.', 'ciso', NOW(6) - INTERVAL 8 DAY, NOW(6) + INTERVAL 120 DAY, 'champion', NOW(6) - INTERVAL 9 DAY, 'ciso', NOW(6) - INTERVAL 8 DAY, 'four_eyes', NULL, b'1', NULL, NULL, 'A08', 'trivy', 'Trivy', '0.57.1', NULL, NULL, NULL),
         (5010, ${ctx.repos.ledgerId}, NULL, ${sqlStr(fp('issue-5010'))}, 'vulnerability', 'CVE-2021-44228', 'log4j-core', '2.14.1', 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', 'pom.xml', 51, 'grype', 'critical', 0.975, b'1', 10.0, NULL, 'fixed', '2.17.1', NULL, 'Apache Log4j2 JNDI lookup vulnerability.', 'open', NOW(6) - INTERVAL 3 DAY, NOW(6) - INTERVAL 3 DAY, NULL, 1003, 1003, 1, 'under_review', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, b'0', NULL, NULL, 'A06', 'grype', 'Grype', '0.104.0', NULL, NULL, NULL),
         (5011, ${ctx.repos.ledgerId}, NULL, ${sqlStr(fp('issue-5011'))}, 'vulnerability', 'CVE-2024-3094', 'xz-utils', '5.6.0', 'pkg:deb/debian/xz-utils@5.6.0', NULL, NULL, 'grype', 'critical', 0.892, b'1', 10.0, NULL, 'fixed', '5.6.1', NULL, 'Malicious backdoor discovered in upstream xz/liblzma 5.6.0.', 'resolved', NOW(6) - INTERVAL 20 DAY, NOW(6) - INTERVAL 3 DAY, NOW(6) - INTERVAL 18 DAY, 1003, 1003, 2, 'fixed', NULL, 'Upgraded base package to 5.6.1 and verified checksum.', 'lead', NOW(6) - INTERVAL 18 DAY, NULL, NULL, NULL, NULL, NULL, NULL, NULL, b'1', NULL, NULL, 'A06', 'grype', 'Grype', '0.104.0', 172800, NULL, NULL),
         (5012, ${ctx.repos.gatewayId}, NULL, ${sqlStr(fp('issue-5012'))}, 'sast', 'go-insecure-tls-skip-verify', NULL, NULL, NULL, 'pkg/proxy/client.go', 44, 'semgrep', 'high', NULL, b'0', NULL, NULL, NULL, NULL, NULL, 'TLS verification skipped in internal upstream client.', 'open', NOW(6) - INTERVAL 40 DAY, NOW(6) - INTERVAL 40 DAY, NULL, 1004, 1004, 1, 'will_not_fix', NULL, 'Legacy waiver awaiting renewal (lapsed).', 'admin', NOW(6) - INTERVAL 70 DAY, NOW(6) - INTERVAL 5 DAY, NULL, NULL, NULL, NULL, 'legacy', NULL, NULL, NULL, NULL, 'A02', 'semgrep', 'Semgrep', '1.145.0', NULL, NULL, NULL),
         (5013, ${ctx.repos.gatewayId}, NULL, ${sqlStr(fp('issue-5013'))}, 'vulnerability', 'CVE-2024-5535', 'openssl', '3.0.11', 'pkg:generic/openssl@3.0.11', 'go.mod', 12, 'grype', 'medium', 0.042, b'0', 5.3, NULL, 'fixed', '3.0.14', NULL, 'SSL_select_next_proto buffer overread.', 'resolved', NOW(6) - INTERVAL 55 DAY, NOW(6) - INTERVAL 40 DAY, NOW(6) - INTERVAL 40 DAY, 1004, 1004, 2, 'fixed', NULL, 'Upgraded OpenSSL runtime.', 'lead', NOW(6) - INTERVAL 40 DAY, NULL, NULL, NULL, NULL, NULL, NULL, NULL, b'1', NULL, NULL, 'A06', 'grype', 'Grype', '0.104.0', 1296000, NULL, NULL),
         (5014, NULL, ${ctx.containers.checkoutId}, ${sqlStr(fp('issue-5014'))}, 'eol', 'debian-11', 'debian', '11', 'pkg:os/debian@11', NULL, NULL, 'endoflife', 'high', NULL, b'0', NULL, NULL, NULL, NULL, NULL, 'Debian 11 (Bullseye) reached end of regular security support.', 'open', NOW(6) - INTERVAL 3 HOUR, NOW(6) - INTERVAL 3 HOUR, NULL, 1006, 1006, 1, 'under_review', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, b'1', NULL, NULL, NULL, 'endoflife', 'endoflife.date', NULL, NULL, NULL, NULL),
         (5015, NULL, ${ctx.containers.checkoutId}, ${sqlStr(fp('issue-5015'))}, 'vulnerability', 'CVE-2024-5535', 'openssl', '3.0.11', 'pkg:deb/debian/openssl@3.0.11-1~deb12u2', NULL, NULL, 'grype', 'medium', 0.042, b'0', 5.3, NULL, 'fixed', '3.0.14', NULL, 'OpenSSL buffer overread in ALPN negotiation.', 'open', NOW(6) - INTERVAL 3 HOUR, NOW(6) - INTERVAL 3 HOUR, NULL, 1006, 1006, 1, 'not_affected', 'component_not_present', 'ALPN extension disabled on internal container listener.', 'lead', NOW(6) - INTERVAL 2 HOUR, NULL, NULL, NULL, NULL, NULL, 'legacy', NULL, b'0', NULL, NULL, 'A06', 'grype', 'Grype', '0.104.0', NULL, NULL, NULL),
         (5016, ${ctx.repos.checkoutId}, NULL, ${sqlStr(fp('issue-5016'))}, 'secret', 'test-fixture-token', NULL, NULL, NULL, 'src/test/auth_fixture.ts', 12, 'gitleaks', 'low', NULL, b'0', NULL, NULL, NULL, NULL, NULL, 'Test fixture key matched by standing rule #201.', 'open', NOW(6) - INTERVAL 2 HOUR, NOW(6) - INTERVAL 2 HOUR, NULL, 1002, 1002, 1, 'not_affected', 'vulnerable_code_not_in_execute_path', 'Dummy test fixtures excluded from production artifacts.', NULL, NOW(6) - INTERVAL 2 HOUR, NOW(6) + INTERVAL 160 DAY, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'A02', 'gitleaks', 'Grype', '8.30.1', NULL, NULL, 201);`,
    );

    // Fix issue 5016 tool_name to Gitleaks and add triage events + ticket + findings (including multiple occurrences in scan 1002!).
    emit(`UPDATE t_issue SET tool_name = 'Gitleaks' WHERE id = 5016;`);
    emit(
        `INSERT INTO t_issue_ticket (issue_id, provider, ticket_key, ticket_url, status, created_at, updated_at) VALUES
         (5001, 'gitlab', 'GITLAB-412', 'https://gitlab.example.test/payments/security-backlog/-/issues/412', 'opened', NOW(6) - INTERVAL 10 DAY, NOW(6) - INTERVAL 1 DAY);`,
    );
    emit(
        `INSERT INTO t_issue_triage_event (issue_id, from_status, to_status, justification, comment, actor, origin, occurred_at, expires_at, scan_id, requested_status, rule_id) VALUES
         (5001, 'under_review', 'affected', NULL, 'Confirmed log4j-core 2.14.1 is loaded in checkout-api runtime.', 'champion', 'manual', NOW(6) - INTERVAL 12 DAY, NULL, 1001, NULL, NULL),
         (5001, 'affected', 'under_review', NULL, 'Re-opened after patch branch check.', 'lead', 'manual', NOW(6) - INTERVAL 3 DAY, NULL, 1002, NULL, NULL),
         (5003, 'under_review', 'pending_approval', 'vulnerable_code_not_in_execute_path', 'Sandbox test token used only in integration harness; awaiting rotation.', 'champion', 'manual', NOW(6) - INTERVAL 1 HOUR, NOW(6) + INTERVAL 30 DAY, 1002, 'not_affected', NULL),
         (5005, 'pending_approval', 'will_not_fix', NULL, 'Approved four-eyes risk acceptance for public logo bucket.', 'lead', 'manual', NOW(6) - INTERVAL 10 DAY, NOW(6) + INTERVAL 80 DAY, 1001, NULL, NULL),
         (5009, 'pending_approval', 'not_affected', 'vulnerable_code_not_in_execute_path', 'Default typing disabled across all ObjectMapper beans.', 'ciso', 'manual', NOW(6) - INTERVAL 8 DAY, NOW(6) + INTERVAL 120 DAY, 1001, NULL, NULL),
         (5016, 'under_review', 'not_affected', 'vulnerable_code_not_in_execute_path', 'Dummy test fixtures excluded from production artifacts.', NULL, 'rule', NOW(6) - INTERVAL 2 HOUR, NOW(6) + INTERVAL 160 DAY, 1002, NULL, 201);`,
    );

    // Findings (occurrences) for scan 1002 (note multiple occurrences on same rule/file on different lines!).
    emit(
        `INSERT INTO t_finding (scan_id, type, severity, identifier, package_name, package_version, purl, file_path, line, source, epss_score, is_kev, created_at, cvss_score, fix_state, fix_versions, issue_id, is_direct_dependency, description, owasp_category, tool, tool_name, tool_version) VALUES
         (1002, 'vulnerability', 'critical', 'CVE-2021-44228', 'log4j-core', '2.14.1', 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', 'pom.xml', 48, 'grype', 0.975, b'1', NOW(6) - INTERVAL 2 HOUR, 10.0, 'fixed', '2.17.1', 5001, b'1', 'Apache Log4j2 JNDI lookup RCE.', 'A06', 'grype', 'Grype', '0.104.0'),
         (1002, 'vulnerability', 'high', 'CVE-2021-23337', 'lodash', '4.17.20', 'pkg:npm/lodash@4.17.20', 'web/package-lock.json', 1120, 'grype', 0.641, b'0', NOW(6) - INTERVAL 2 HOUR, 7.2, 'fixed', '4.17.21', 5002, b'0', 'Prototype/command injection in lodash.', 'A06', 'grype', 'Grype', '0.104.0'),
         (1002, 'secret', 'critical', 'stripe-access-token', NULL, NULL, NULL, 'src/config/payments.ts', 19, 'gitleaks', NULL, b'0', NOW(6) - INTERVAL 2 HOUR, NULL, NULL, NULL, 5003, NULL, 'Stripe API key pattern detected.', 'A02', 'gitleaks', 'Gitleaks', '8.30.1'),
         (1002, 'secret', 'critical', 'stripe-access-token', NULL, NULL, NULL, 'src/config/payments.ts', 47, 'gitleaks', NULL, b'0', NOW(6) - INTERVAL 2 HOUR, NULL, NULL, NULL, 5003, NULL, 'Stripe API key pattern detected (secondary fallback).', 'A02', 'gitleaks', 'Gitleaks', '8.30.1'),
         (1002, 'sast', 'high', 'java-sql-concatenation', NULL, NULL, NULL, 'src/main/java/com/example/checkout/OrderRepository.java', 84, 'semgrep', NULL, b'0', NOW(6) - INTERVAL 2 HOUR, NULL, NULL, NULL, 5004, NULL, 'SQL query constructed by string concatenation.', 'A03', 'semgrep', 'Semgrep', '1.145.0'),
         (1002, 'sast', 'high', 'java-sql-concatenation', NULL, NULL, NULL, 'src/main/java/com/example/checkout/OrderRepository.java', 132, 'semgrep', NULL, b'0', NOW(6) - INTERVAL 2 HOUR, NULL, NULL, NULL, 5004, NULL, 'SQL query constructed by string concatenation.', 'A03', 'semgrep', 'Semgrep', '1.145.0'),
         (1002, 'sast', 'high', 'java-sql-concatenation', NULL, NULL, NULL, 'src/main/java/com/example/checkout/InvoiceRepository.java', 41, 'semgrep', NULL, b'0', NOW(6) - INTERVAL 2 HOUR, NULL, NULL, NULL, 5004, NULL, 'SQL query constructed by string concatenation.', 'A03', 'semgrep', 'Semgrep', '1.145.0'),
         (1002, 'iac', 'medium', 'CKV_AWS_20', NULL, NULL, NULL, 'infra/s3.tf', 12, 'checkov', NULL, b'0', NOW(6) - INTERVAL 2 HOUR, NULL, NULL, NULL, 5005, NULL, 'S3 bucket ACL permits public read.', 'A05', 'checkov', 'Checkov', '3.2.500'),
         (1002, 'license', 'medium', 'AGPL-3.0-only', 'pdf-writer-ext', '1.2.0', 'pkg:npm/pdf-writer-ext@1.2.0', 'web/package.json', 34, 'syft', NULL, b'0', NOW(6) - INTERVAL 2 HOUR, NULL, NULL, NULL, 5006, b'0', 'Disallowed AGPL-3.0-only license.', NULL, 'syft', 'Syft', '1.38.0'),
         (1002, 'quality', 'low', 'java-redundant-cast', NULL, NULL, NULL, 'src/main/java/com/example/checkout/PaymentMapper.java', 31, 'semgrep', NULL, b'0', NOW(6) - INTERVAL 2 HOUR, NULL, NULL, NULL, 5007, NULL, 'Redundant explicit cast.', NULL, 'semgrep', 'Semgrep', '1.145.0'),
         (1002, 'quality', 'negligible', 'ts-unused-import', NULL, NULL, NULL, 'web/src/components/CartSummary.tsx', 4, 'semgrep', NULL, b'0', NOW(6) - INTERVAL 2 HOUR, NULL, NULL, NULL, 5008, NULL, 'Unused import.', NULL, 'semgrep', 'Semgrep', '1.145.0'),
         (1001, 'vulnerability', 'critical', 'CVE-2021-44228', 'log4j-core', '2.14.1', 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', 'pom.xml', 48, 'grype', 0.975, b'1', NOW(6) - INTERVAL 14 DAY, 10.0, 'fixed', '2.17.1', 5001, b'1', 'Apache Log4j2 JNDI lookup RCE.', 'A06', 'grype', 'Grype', '0.104.0');`,
    );

    // 9. API Contracts & Endpoints (for Attack Surface, Attack Paths, Repository APIs).
    emit(
        `INSERT INTO t_api_contract (repository_id, scan_id, contract_path, format, title, version, endpoints_count, created_at) VALUES
         (${ctx.repos.checkoutId}, 1002, 'openapi/checkout-api.yaml', 'openapi3', 'Checkout Payment API', '2.4.1', 4, NOW(6) - INTERVAL 2 HOUR);`,
    );
    emit(
        `INSERT INTO t_api_endpoint (scan_id, repository_id, http_method, path, auth_required, auth_type, visibility, file_path, line_number, framework, operation_id, summary, tags, created_at) VALUES
         (1002, ${ctx.repos.checkoutId}, 'POST', '/api/v2/payments/checkout', b'0', NULL, 'PUBLIC', 'src/main/java/com/example/checkout/CheckoutController.java', 42, 'spring', 'createCheckout', 'Initiates a public guest checkout session', 'payments', NOW(6) - INTERVAL 2 HOUR),
         (1002, ${ctx.repos.checkoutId}, 'GET', '/api/v2/payments/{id}/receipt', b'1', 'bearer', 'PUBLIC', 'src/main/java/com/example/checkout/CheckoutController.java', 98, 'spring', 'getReceipt', 'Returns signed checkout receipt', 'payments', NOW(6) - INTERVAL 2 HOUR),
         (1002, ${ctx.repos.checkoutId}, 'POST', '/api/v2/webhooks/psp', b'0', 'hmac', 'PUBLIC', 'src/main/java/com/example/checkout/WebhookController.java', 27, 'spring', 'pspWebhook', 'Receives payment provider settlement events', 'webhooks', NOW(6) - INTERVAL 2 HOUR),
         (1002, ${ctx.repos.checkoutId}, 'GET', '/internal/debug/orders', b'0', NULL, 'INTERNAL', 'src/main/java/com/example/checkout/DebugController.java', 15, 'spring', 'debugOrders', 'Unauthenticated diagnostic route (shadow API)', 'debug', NOW(6) - INTERVAL 2 HOUR),
         (1004, ${ctx.repos.gatewayId}, 'GET', '/healthz', b'0', NULL, 'PUBLIC', 'pkg/server/routes.go', 22, 'chi', 'healthz', 'Gateway health probe', 'ops', NOW(6) - INTERVAL 40 DAY);`,
    );

    // 10. Gate verdicts.
    emit(
        `INSERT INTO t_gate_verdict (id, repo_id, container_id, passed, evaluated, violations, critical_count, high_count, medium_count, low_count, fail_on_severity, policy_source, policy_version, relaxations_ignored, decided_at, decided_by) VALUES
         (${sqlStr(randomUUID())}, ${ctx.repos.checkoutId}, NULL, 0, 9, 3, 2, 1, 0, 0, 'CRITICAL', 'target', 1, 1, NOW(6) - INTERVAL 90 MINUTE, 'ci-pipeline'),
         (${sqlStr(randomUUID())}, ${ctx.repos.ledgerId}, NULL, 0, 4, 1, 1, 0, 0, 0, 'HIGH', 'global', 1, 0, NOW(6) - INTERVAL 2 DAY, 'ci-pipeline'),
         (${sqlStr(randomUUID())}, NULL, ${ctx.containers.gatewayId}, 1, 2, 0, 0, 0, 0, 0, 'HIGH', 'global', 1, 0, NOW(6) - INTERVAL 1 DAY, 'ci-pipeline'),
         (${sqlStr(randomUUID())}, NULL, ${ctx.containers.checkoutId}, 0, 3, 1, 0, 1, 0, 0, 'HIGH', 'global', 1, 0, NOW(6) - INTERVAL 3 HOUR, 'ci-pipeline');`,
    );

    // 11. Compliance snapshots (5 monthly periods, showing growth + recovery).
    const periods = [
        ['2026-08', 68, 'PARTIAL', 4, 4, 3],
        ['2026-09', 74, 'PARTIAL', 4, 4, 4],
        ['2026-10', 55, 'NON_COMPLIANT', 6, 4, 4],
        ['2026-11', 71, 'PARTIAL', 6, 5, 5],
        ['2026-12', 79, 'PARTIAL', 6, 5, 5],
    ];
    for (const [period, baseScore, status, targets, observed, fresh] of periods) {
        for (const [fw, delta] of [['NIS_2', 0], ['ISO_27001', 4], ['DORA', -3], ['PCI_DSS', -2], ['EU_CRA', 2], ['SOC_2', 5]]) {
            const sc = Math.max(0, Math.min(100, baseScore + delta));
            emit(
                `INSERT INTO t_compliance_snapshot (id, period, framework, score, status, targets, observed_targets, fresh_targets, freshness_days, eol_enabled, code_analysis_reaches, controls_total, controls_declared, soa_findings, captured_at)
                 VALUES (${sqlStr(randomUUID())}, ${sqlStr(period)}, ${sqlStr(fw)}, ${sc}, ${sqlStr(status)}, ${targets}, ${observed}, ${fresh}, 30, 1, 1, 4, 3, 1, STR_TO_DATE('${period}-28 23:00:00', '%Y-%m-%d %H:%i:%s'));`,
            );
        }
    }

    // 12. OWASP weekly coverage (6 weeks across A01..A10 for checkout-api).
    const owaspCategories = ['A01', 'A02', 'A03', 'A04', 'A05', 'A06', 'A07', 'A08', 'A09', 'A10'];
    for (let w = 5; w >= 0; w--) {
        const mondayDays = w * 7 + ((new Date().getUTCDay() + 6) % 7);
        for (const cat of owaspCategories) {
            const state = cat === 'A04' || cat === 'A09' ? 'UNMEASURED' : (cat === 'A02' || cat === 'A03' || cat === 'A06') ? 'WITH_FINDINGS' : 'COVERED';
            const openCount = cat === 'A06' ? 2 + (w > 2 ? 1 : 0) : cat === 'A03' ? 1 : cat === 'A02' ? 1 : 0;
            const settledCount = cat === 'A05' || cat === 'A08' ? 1 : 0;
            emit(
                `INSERT INTO t_owasp_weekly_coverage (week_start, target_kind, target_id, category, state, open_count, settled_count, captured_at)
                 VALUES (DATE_SUB(UTC_DATE(), INTERVAL ${mondayDays} DAY), 'REPOSITORY', ${ctx.repos.checkoutId}, ${sqlStr(cat)}, ${sqlStr(state)}, ${openCount}, ${settledCount}, NOW(6));`,
            );
        }
    }

    // 13. SARIF / Coverage / Test Report / Build SBOM imports (repository-imports.png).
    const shaDummy = fp('import-doc');
    emit(
        `INSERT INTO t_sarif_import (source_id, source_slug, repo_id, tools, document_sha256, results_count, created_count, resolved_count, reopened_count, imported_at, imported_by, api_key_id) VALUES
         (${ctx.sources.trivyId}, 'trivy-ci', ${ctx.repos.checkoutId}, 'Trivy', ${sqlStr(shaDummy)}, 14, 2, 1, 0, NOW(6) - INTERVAL 5 HOUR, 'ci-estate-reader', ${sqlStr(ctx.keys.ciGlobalId)}),
         (${ctx.sources.trivyId}, 'trivy-ci', ${ctx.repos.checkoutId}, 'Trivy', ${sqlStr(fp('import-doc-2'))}, 12, 0, 2, 0, NOW(6) - INTERVAL 3 DAY, 'ci-estate-reader', ${sqlStr(ctx.keys.ciGlobalId)});`,
    );
    emit(
        `INSERT INTO t_coverage_import (id, source_id, source_slug, repo_id, format, tool_version, lines_covered, lines_total, branches_covered, branches_total, commit_sha, branch_name, document_sha256, imported_at, imported_by, api_key_id, packages_state) VALUES
         (301, ${ctx.sources.jacocoId}, 'jacoco-ci', ${ctx.repos.checkoutId}, 'jacoco', '0.8.12', 1842, 2150, 412, 520, '9f2e44a1c8d7b6543210fedcba9876543210abcd', 'main', ${sqlStr(fp('cov-doc'))}, NOW(6) - INTERVAL 4 HOUR, 'ci-estate-reader', ${sqlStr(ctx.keys.ciGlobalId)}, 'listed');`,
    );
    emit(
        `INSERT INTO t_coverage_package (import_id, path, lines_covered, lines_total, branches_covered, branches_total) VALUES
         (301, 'com/example/checkout/service', 920, 1020, 210, 250),
         (301, 'com/example/checkout/controller', 640, 750, 140, 180),
         (301, 'com/example/checkout/repo', 282, 380, 62, 90);`,
    );
    emit(
        `INSERT INTO t_test_report_import (id, source_id, source_slug, repo_id, format, documents_count, suites_count, tests_count, failures_count, errors_count, skipped_count, commit_sha, branch_name, document_sha256, imported_at, imported_by, api_key_id) VALUES
         (401, ${ctx.sources.junitId}, 'junit-ci', ${ctx.repos.checkoutId}, 'junit', 2, 3, 148, 0, 0, 2, '9f2e44a1c8d7b6543210fedcba9876543210abcd', 'main', ${sqlStr(fp('test-doc'))}, NOW(6) - INTERVAL 4 HOUR, 'ci-estate-reader', ${sqlStr(ctx.keys.ciGlobalId)});`,
    );
    emit(
        `INSERT INTO t_test_suite_result (import_id, name, tests_count, failures_count, errors_count, skipped_count) VALUES
         (401, 'com.example.checkout.PaymentFlowTest', 68, 0, 0, 0),
         (401, 'com.example.checkout.RefundIntegrationTest', 52, 0, 0, 1),
         (401, 'com.example.checkout.SignatureVerificationTest', 28, 0, 0, 1);`,
    );
    emit(
        `INSERT INTO t_build_sbom (id, source_id, source_slug, repo_id, spec_version, tool, components_count, commit_sha, branch_name, document_sha256, imported_at, imported_by, api_key_id) VALUES
         (501, ${ctx.sources.sbomId}, 'maven-sbom', ${ctx.repos.checkoutId}, '1.5', 'cyclonedx-maven-plugin 2.8.2', 86, '9f2e44a1c8d7b6543210fedcba9876543210abcd', 'main', ${sqlStr(fp('sbom-doc'))}, NOW(6) - INTERVAL 4 HOUR, 'ci-estate-reader', ${sqlStr(ctx.keys.ciGlobalId)});`,
    );

    // 14. Forge Connections, Discovery & Repositories.
    const gitlabConnId = '11111111-1111-4111-8111-111111111111';
    const githubConnId = '22222222-2222-4222-8222-222222222222';
    const sealedGitlabTok = sealSecret(encKey, 'glpat-demo-forge-token', `forge_connection:${gitlabConnId}:token`);
    const sealedGithubTok = sealSecret(encKey, 'ghp_DemoOrgToken', `forge_connection:${githubConnId}:token`);
    emit(
        `INSERT INTO t_forge_connection (id, name, kind, edition, base_url, owner, internal_network, ca_pem, token, credential_kind, scopes, can_write, token_expires_at, forge_version, probed_at, created_at, created_by, updated_at, updated_by) VALUES
         (${sqlStr(gitlabConnId)}, 'Internal GitLab', 'gitlab', 'gitlab_self_managed', 'https://git.example.test', NULL, b'1', ${sqlStr(ctx.caPem)}, ${sqlStr(sealedGitlabTok)}, 'project_or_personal', 'read_api,read_repository', b'0', NOW(6) + INTERVAL 120 DAY, '17.6.0-ee', NOW(6) - INTERVAL 1 HOUR, NOW(6) - INTERVAL 10 DAY, 'admin', NOW(6) - INTERVAL 1 HOUR, 'admin'),
         (${sqlStr(githubConnId)}, 'GitHub Mirrors', 'github', 'github_com', 'https://github.com', 'demo-org', b'0', NULL, ${sqlStr(sealedGithubTok)}, 'fine_grained', 'contents:read,metadata:read', NULL, NOW(6) + INTERVAL 7 DAY, 'github.com', NOW(6) - INTERVAL 2 HOUR, NOW(6) - INTERVAL 30 DAY, 'admin', NOW(6) - INTERVAL 2 HOUR, 'admin');`,
    );
    emit(
        `INSERT INTO t_forge_discovery (id, connection_id, state, reason, detail, requested_at, requested_by, attempts, started_at, finished_at, namespaces_seen, repositories_seen, repositories_skipped, requests_made, rate_limit_wait_seconds, new_count, changed_count, gone_count) VALUES
         (601, ${sqlStr(gitlabConnId)}, 'completed', NULL, NULL, NOW(6) - INTERVAL 2 HOUR, 'admin', 1, NOW(6) - INTERVAL 2 HOUR, NOW(6) - INTERVAL 2 HOUR + INTERVAL 14 SECOND, 4, 10, 1, 18, 0, 3, 1, 0);`,
    );
    const forgeRepos = [
        ['101', 'payments/checkout-api', 'payments', 0, 'checkout-api', 'main', 0, 0, 'internal', 'Java', 601, 601, null],
        ['102', 'payments/ledger-service', 'payments', 0, 'ledger-service', 'main', 0, 0, 'internal', 'Java', 601, 601, null],
        ['103', 'payments/fraud-scoring', 'payments', 0, 'fraud-scoring', 'main', 0, 0, 'internal', 'Python', 601, 601, null],
        ['104', 'payments/payout-scheduler', 'payments', 0, 'payout-scheduler', 'main', 0, 0, 'internal', 'Go', 601, 601, null],
        ['105', 'platform/gateway-proxy', 'platform', 0, 'gateway-proxy', 'main', 0, 0, 'internal', 'Go', 601, 601, null],
        ['106', 'platform/secrets-rotator', 'platform', 0, 'secrets-rotator', 'main', 0, 0, 'internal', 'Rust', 601, 601, null],
        ['107', 'data/warehouse-etl', 'data', 0, 'warehouse-etl', 'main', 0, 0, 'private', 'Python', 601, 601, null],
        ['108', 'people/playground-notes', 'people', 1, 'playground-notes', 'main', 0, 0, 'private', 'Markdown', 601, 601, null],
        ['109', 'platform/legacy-fork', 'platform', 0, 'legacy-fork', 'master', 0, 1, 'internal', 'Shell', 601, 601, null],
        ['110', 'payments/old-sdk', 'payments', 0, 'old-sdk', 'main', 1, 0, 'internal', 'JavaScript', 601, 601, null],
    ];
    for (const [fid, fpath, ns, pers, rname, br, arch, fork, vis, lang, firstBy, lastBy] of forgeRepos) {
        emit(
            `INSERT INTO t_forge_repository (connection_id, forge_id, full_path, namespace_path, personal, name, default_branch, archived, fork, visibility, last_activity_at, language, size_bytes, http_url, ssh_url, web_url, first_seen_by, first_seen_at, last_seen_by, last_seen_at)
             VALUES (${sqlStr(gitlabConnId)}, ${sqlStr(fid)}, ${sqlStr(fpath)}, ${sqlStr(ns)}, b'${pers}', ${sqlStr(rname)}, ${sqlStr(br)}, b'${arch}', b'${fork}', ${sqlStr(vis)}, NOW(6) - INTERVAL 3 DAY, ${sqlStr(lang)}, 245000, ${sqlStr(`https://git.example.test/${fpath}.git`)}, ${sqlStr(`ssh://git@git.example.test/${fpath}.git`)}, ${sqlStr(`https://git.example.test/${fpath}`)}, ${firstBy}, NOW(6) - INTERVAL 2 HOUR, ${lastBy}, NOW(6) - INTERVAL 2 HOUR);`,
        );
    }
    emit(
        `INSERT INTO t_forge_import_link (repository_id, connection_id, forge_id, discovery_id, imported_at, imported_by) VALUES
         (${ctx.repos.checkoutId}, ${sqlStr(gitlabConnId)}, '101', 601, NOW(6) - INTERVAL 9 DAY, 'admin'),
         (${ctx.repos.ledgerId}, ${sqlStr(gitlabConnId)}, '102', 601, NOW(6) - INTERVAL 9 DAY, 'admin'),
         (${ctx.repos.gatewayId}, ${sqlStr(gitlabConnId)}, '105', 601, NOW(6) - INTERVAL 9 DAY, 'admin');`,
    );

    // 15. AI OWASP Report for checkout-api (/repositories/:id/owasp).
    const owaspMarkdown = `## Summary

The **checkout-api** service exposes three public HTTP endpoints and runs two high-priority open vulnerabilities alongside one SQL concatenation finding.

## Priority findings

- **A06:2021 — Vulnerable and Outdated Components**: \`log4j-core 2.14.1\` (\`CVE-2021-44228\`, KEV) requires an immediate upgrade to \`2.17.1\`.
- **A03:2021 — Injection**: Parameterize the dynamic query in \`OrderRepository.java\` and \`InvoiceRepository.java\`.
- **A02:2021 — Cryptographic Failures**: Rotate the sandbox Stripe token found in \`src/config/payments.ts\` and remove inline allow comments.

## Verification

Re-run the pipeline gate after upgrading \`log4j-core\` and parameterizing the SQL queries.`;
    emit(
        `INSERT INTO t_ai_review_result (scan_id, repo_id, model, prompt, response, status, created_at, inputs, evidence_identifiers) VALUES
         (1002, ${ctx.repos.checkoutId}, 'qwen2.5-coder:32b', 'Review OWASP Top 10:2021 posture for checkout-api', ${sqlStr(owaspMarkdown)}, 'COMPLETED', NOW(6) - INTERVAL 1 HOUR, '{"openIssues":6}', '["CVE-2021-44228","java-sql-concatenation","stripe-access-token"]');`,
    );

    // 16. Checklist contact profiles & assignments (populate PO / SII / BA for checklist-contacts.png).
    emit(
        `UPDATE t_checklist_item SET contact = CASE
            WHEN item_position <= 24 THEN 'PO'
            WHEN item_position <= 48 THEN 'SII'
            ELSE 'BA'
         END;`,
    );
    emit(
        `INSERT INTO t_checklist_contact (project_id, profile, account_id, linked_by, linked_at) VALUES
         (${ctx.projects.checkoutId}, 'PO', ${ctx.users.leadId}, 'admin', NOW(6) - INTERVAL 4 DAY),
         (${ctx.projects.checkoutId}, 'SII', ${ctx.users.championId}, 'admin', NOW(6) - INTERVAL 4 DAY),
         (${ctx.projects.checkoutId}, 'BA', ${ctx.users.devId}, 'admin', NOW(6) - INTERVAL 4 DAY);`,
    );

    console.log(lines.join('\n'));
}

if (PHASE === 'pre') {
    await runPre();
} else if (PHASE === 'api') {
    await runApi();
} else if (PHASE === 'sql') {
    runSql();
} else {
    throw new Error(`unknown --phase=${PHASE}`);
}
