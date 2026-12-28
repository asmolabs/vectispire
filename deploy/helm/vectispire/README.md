# Vectispire Helm chart

Vectispire 2's control plane on Kubernetes, as [decision 0038](../../../docs/architecture/en/decisions/0038-deploying-on-kubernetes.md)
lays it out. The installation guide's [Kubernetes section](../../../docs-site/getting-started/installation.md#kubernetes)
is the walkthrough. This file is the chart's reference.

## What it deploys

- **The control plane**, a Deployment pinned by digest, one replica, `strategy: Recreate`, the built-in
  worker off. It serves the interface from the same binary, behind a Service and an Ingress. Before it starts,
  an init container brings the schema up to date under the schema's owner — see [The database](#the-database).
- **The audit mirror's volume**, one file per pod, kept by an uninstall (`helm.sh/resource-policy: keep`).
- **Optional:** NetworkPolicies, and scan agents in pods with a Docker-in-Docker sidecar (`agents.enabled`).

**Kubernetes 1.29 or later** (`kubeVersion`): the agents' Docker daemon is a native sidecar, on by default
from 1.29 and GA in 1.33 — see [Scan agents](#scan-agents).

What it does not deploy:

- **The database**: point `database.url` at your MySQL or PostgreSQL, and create its two accounts.
- **The Secrets**: create them yourself, as shown below.
- **Agents on a Docker host outside the cluster**, which is where they are recommended to run.

**In one namespace.** Nothing the chart renders is cluster-wide: with agents off, every object lands in
the release's namespace, and an account that can only write there can install it. With agents in the
cluster, set `agents.namespace: ""` and `agents.createNamespace: false` to keep them in that namespace
too — see [Scan agents](#scan-agents).

**Report plugins answer 409 `report-executor-unavailable`** on this installation. The control plane has
no container endpoint, and report plugins need one (decision 0038, option D).

## Secrets

Each Secret reaches the pod as a file under `/run/secrets`, never as a variable. Create them yourself:

```bash
kubectl -n vectispire create secret generic vectispire-database \
  --from-literal=password="$(openssl rand -base64 24)"   # gitleaks:allow
kubectl -n vectispire create secret generic vectispire-database-owner \
  --from-literal=password="$(openssl rand -base64 24)"   # gitleaks:allow
kubectl -n vectispire create secret generic vectispire-keys \
  --from-literal=encryption-key="$(openssl rand -base64 32)" \
  --from-literal=bootstrap-password="$(openssl rand -base64 24)"   # gitleaks:allow
kubectl -n vectispire create secret tls vectispire-tls --cert=tls.crt --key=tls.key
```

| Value | Key (default) | Becomes |
|---|---|---|
| `secrets.encryptionKey` | `encryption-key` | `/run/secrets/encryption_key`, read through `ENCRYPTION_KEY_FILE`. **Back it up**: it decrypts every deployment key and token. |
| `database.password` | `password` | `/run/secrets/VECTISPIRE_DB_PASSWORD`, the application's account |
| `database.owner.password` | `password` | `/run/secrets/owner/password` in the `upgrade-schema` init container alone, read through `VECTISPIRE_DB_PASSWORD_FILE` |
| `secrets.bootstrapPassword` | `bootstrap-password` | the first administrator's password, read while no account exists |
| `secrets.signingKey` | `signing-key` | `vectispire.signing.key` — optional; set it with two replicas, and keep it |
| `secrets.oidcClientSecret` | `oidc-client-secret` | `vectispire.oidc.client-secret`, with `oidc.issuer` |
| `secrets.previousEncryptionKeys` | `previous-encryption-keys` | during a key rotation only |
| `secrets.mailPassword` | `mail-password` | `VECTISPIRE_MAIL_PASSWORD`, the relay's password, with `mail.username` |
| `secrets.metricsScrapeToken` | `metrics-scrape-token` | `vectispire.metrics.scrape-token`, the bearer a Prometheus server scrapes `/actuator/prometheus` with — optional, at least 32 characters |

## Required values

The chart refuses to render without these. Each refusal names its reason.

- `image.digest` — and `agents.image.digest` with agents. **Empty in this chart until the release has
  pushed the images**: the release notes name both digests.
- `database.url`, a JDBC URL (`jdbc:mysql://…` or `jdbc:postgresql://…`), and `database.password.secretName`
- `database.owner.password.secretName`, unless `database.acknowledgeSingleAccount` is set
- `secrets.encryptionKey.secretName`
- `trustedProxies` — the ingress controller's addresses or CIDR. Empty, every audit entry names the
  controller and TLS ending at the Ingress reads as plain HTTP. **With `networkPolicy.enabled`**: a peer
  in that range is believed about the client's address, so without a policy any pod calling port 3180
  directly could name any address — a fresh rate-limit bucket on every request, an audit entry naming
  somebody else. `trustedProxiesWithoutNetworkPolicy` renders it anyway, for a range holding the
  controller alone. The policy is enforced only by a CNI that enforces NetworkPolicy.
- `ingress.tls.secretName`, unless `ingress.allowPlainHttp` is set
- with agents: `agents.controlPlaneUrl`, over `https://` (the agent sends its key on every poll),
  `agents.token.secretName`, `agents.signingKey.secretName` (without a pinned key the agent's results are
  accepted unattested), `agents.networkPolicy.excludeCidrs`, `ports` on each
  `agents.networkPolicy.allowTo` entry, and `agents.nodeSelector` with `agents.tolerations` (below)

See `values.example.yaml` for a complete installation.

**Checked before any template renders.** `values.schema.json` gives every key of `values.yaml` its type,
and `helm install`, `upgrade`, `lint` and `template` refuse values that do not match it: a key the chart
does not know (`storageClass` for `storageClassName` was otherwise ignored), a wrong type (`enabled:
"false"`, a string, reads as true), `database.url`, `database.password.secretName` or
`secrets.encryptionKey.secretName` left empty, and any image — the agents' Docker daemon's included —
without its `sha256:` digest. The maps that are yours to fill stay open: `resources`, `affinity`,
`tolerations`, `extraEnv`, the network policies' peers; annotations and node selectors take strings
only, as Kubernetes does. The guards that weigh several values together stay in the templates, whose
messages give the reason. `ci/refused/` holds one file per kind of refusal, and CI checks the schema
refuses each.

## The database

MySQL 8.4 LTS or 9.x, or PostgreSQL 17 or 19, installed and backed up by you:

- **A JDBC URL**, `jdbc:mysql://host:3306/db` or `jdbc:postgresql://host:5432/db`, **one host**: `mysql+srv`
  and several hosts are refused at startup. The accounts' names reach the pod as `VECTISPIRE_DB_USER` and
  their passwords as files, which the control plane applies to a `jdbc:` URL only — sqlx's own form
  (`mysql://user:password@…`) keeps the credentials written in it and would leave the Secrets unread, so the
  schema refuses it.
- **TLS** is required when nothing says otherwise and the host is not a one-label name (`mysql`, a Service in
  the same namespace). The URL's `sslMode` / `sslmode`, or `VECTISPIRE_DB_SSL_MODE` in `extraEnv`, says it;
  `database.caCert` gives the server's CA — see [Certificate authorities](#certificate-authorities).
- **MySQL's settings:** `max_allowed_packet` at least `160M`, and `default_time_zone` `'+00:00'`.
- **Connections:** `database.poolSize` (16, from 1 to 1000) per pod, plus two at its start and two for the
  schema's upgrade before it — keep replicas × (poolSize + 2) under the server's `max_connections`.
- **Back up before every upgrade**: there is no down migration.

**Two accounts: the schema's owner migrates, the application's serves** (ASVS V13.2.2). Create both with the
statements of [`docs/en/SWITCH_TO_RUST.md`](../../../docs/en/SWITCH_TO_RUST.md#database-accounts-and-their-privileges):
the owner (`database.owner.user`, `vectispire_owner` by default) may change the schema, the application
(`database.user`, `vectispire_app`) reads and writes rows and nothing else.

Each pod starts with an **init container, `upgrade-schema`**, under the owner: `vectispire upgrade-schema`
applies this release's migrations under the database's migration lock and exits — `schema up to date at
version N: applied […]` or `nothing to apply` in its log (`kubectl logs <pod> -c upgrade-schema`). It exits 1
when the migration or the connection failed: the pod then never starts, and the database is where the failed
step left it — restore the backup, or fix and start again. The owner's password is mounted in that container
alone; the control plane serves under the application's account, and its own migration step finds nothing to
apply, which is a read.

**An init container, not a `pre-upgrade` hook Job.** A hook migrates while the previous release still serves,
and nothing asks a migration to keep the previous release working — the reason the Deployment is `Recreate`.
The init container runs once the previous pod has stopped.

**One account**, the application's owning the schema: set `database.acknowledgeSingleAccount`. No init
container is rendered and the control plane migrates at its start, under an account that serves — an
injection in any request would reach the schema. `database.user` must then hold the owner's privileges.

**From a 1.0 chart release.** `helm upgrade --reuse-values` carries the previous chart's defaults, the Java
keys among them (`database.trustStore`, `agents.trustStore`), which this chart's schema refuses. Upgrade with
`--reset-then-reuse-values`, or with your values file, once `vectispire migrate` has converted the Java
database ([`docs/en/SWITCH_TO_RUST.md`](../../../docs/en/SWITCH_TO_RUST.md)).

## Certificate authorities

**Vectispire 2 reads no keystore.** It verifies every TLS peer against the public roots it carries (webpki),
never the image's or the host's store, and a destination behind a private CA is given that CA as PEM —
trusted **in place of** the public roots, for that destination alone, its name still verified, and a bundle
holding a leaf or a lapsed CA refused at start:

| Destination | Setting |
|---|---|
| The database | `database.caCert`, a Secret holding the PEM: mounted at `/etc/vectispire/db-ca` and named by `VECTISPIRE_DB_SSL_ROOT_CERT`, in the control plane and in `upgrade-schema` alike. Alone, it means `verify-identity`; set `VECTISPIRE_DB_SSL_MODE=verify-ca` in `extraEnv` (passed to the init container too) for a certificate that does not name the host. A Java keystore option in the URL stops the start |
| The mail relay | `VECTISPIRE_MAIL_CA`, the PEM itself, or `VECTISPIRE_MAIL_CA_FILE` / `/run/secrets/VECTISPIRE_MAIL_CA`, in `extraEnv` (a `valueFrom.secretKeyRef`) |
| The OIDC provider | `VECTISPIRE_OIDC_CA`, the same three ways |
| The agent's link to the control plane | `agents.caBundle`, a Secret holding the PEM, named by `VECTISPIRE_TLS_CA_BUNDLE`; its `git` reads `SSL_CERT_FILE` / `SSL_CERT_DIR` (`agents.extraEnv`) for a forge behind a private CA |
| A tracker, a forge, a SIEM collector | the CA pasted in the interface, per destination (`ticket_ca_pem`, the forge connection's, the collector's) |

## The Ingress

The default annotations are ingress-nginx's. Another controller needs the same three settings in its own
words:

- a read timeout of at least 60 s (agents long-poll for 30 s);
- a body size of at least 256 MB (agent results);
- TLS.

**Keep the client's address up to the controller.** `trustedProxies` believes the controller's
`X-Forwarded-For`, which is only what the controller saw; the application takes the rightmost address in
it that `trustedProxies` does not name. Behind a load balancer, with the controller's Service on
`externalTrafficPolicy: Cluster` (the default), a node translates the source (SNAT) and every client
arriving through it shares the node's address — one rate-limit bucket, audit entries and SIEM events
naming the node, or the controller when `trustedProxies` covers the nodes too. A load balancer that passes
packets through needs `externalTrafficPolicy: Local`; one that opens its own connection, the PROXY protocol
at both ends; an HTTP load balancer, the controller passing its `X-Forwarded-For` on (ingress-nginx's
`use-forwarded-headers` and `proxy-real-ip-cidr`) — only when it is the controller's sole way in, or a
client writes that header — with every proxy that appends its address named in `trustedProxies`. The
installation guide's [Ingress section](../../../docs-site/getting-started/installation.md#the-ingress)
details the three.

**One replica is what is supported** (decision 0043 §4); the installation guide's
[One control-plane instance](../../../docs-site/getting-started/installation.md#one-instance) says why.
A second one, at your own risk, needs `replicaCount: 2` and:

- set `ingress.stickySessions`: single sign-on keeps its state in the servlet session;
- set `auditMirror.accessMode: ReadWriteMany`.

## E-mail and the public address

**Before 0.11.1 the chart passed neither**, so no alert, weekly digest or checklist reminder could leave a
Kubernetes installation, and links pointed nowhere.

- `publicUrl` is the address in every link Vectispire writes — the checklist reminders, SARIF's
  information URI, a VEX document's identifier, tracker tickets. Empty, it is `https://<ingress.host>`
  while the Ingress is on, and unset without one. It must start with `http://` or `https://`.
- `mail.host` switches the SMTP relay on; **empty, no mail variable is rendered at all**, because the
  application builds a sender as soon as the host exists and an empty one would make every send fail.
  With a host, `mail.from` is required (unset, the application signs as `vectispire@localhost`, which
  relays refuse), `mail.port` defaults to 587 and `mail.starttls` to `true`. An authenticating relay takes
  `mail.username` and the password from `secrets.mailPassword`, never from the values:

  ```bash
  kubectl -n vectispire create secret generic vectispire-mail --from-literal=password='<the relay password>'   # gitleaks:allow
  ```

  The chart refuses a host with a scheme or a port, a host without `mail.from`, a username without the
  password's Secret, and a username or password without a host.
- With `networkPolicy.restrictEgress`, list the relay in `networkPolicy.egress`.

The relay says where messages leave from; who receives them is a setting in the interface
(notification recipients, the checklist contacts). The checklist reminders also need the setting
`checklist_reminders_enabled` turned on and an e-mail address on each linked account.

## The antivirus (Vectispire 2.0)

`clamav.address` (`host:port`) makes ClamAV's clamd scan every uploaded file — checklist proofs and
workbooks, the SARIF, coverage, test-report, SBOM and VEX imports, rule sets — before it is read or stored
(ASVS V5.4.3). **It is required:** without it the chart refuses to render, unless `clamav.acknowledgeUnscanned`
says uploads may be stored unscanned — then no variable is rendered and the start logs it. The chart
does not run clamd: deploy `clamav/clamav` (a `-debian` tag, which is multi-architecture, pinned by digest) as
a Deployment with a Service on 3310, or as a sidecar, and give it `CLAMD_CONF_AlertExceedsMax=yes` so a file
it would not scan whole is refused rather than passed. clamd needs about 1 GiB of memory, twice that briefly
while freshclam reloads the signatures.

- **Fail closed.** At start the control plane sends `PING` and a stream as long as the largest upload
  (32 MiB); it refuses to start when clamd does not answer, when `StreamMaxLength` is below that, or when it
  would not scan that much whole. Later, an upload clamd gives no verdict on is refused `503` and nothing is
  stored; a detection is refused `422` and audited.
- **clamd has no TLS and no authentication.** Keep its Service inside the cluster and reachable from
  Vectispire's pods only; the name must resolve to a private address — the outbound guard refuses a public
  one. With `networkPolicy.restrictEgress`, list clamd in `networkPolicy.egress`.
- `clamav.connectTimeout` and `clamav.scanTimeout` (durations, `5s` and `50s` when empty).

## The control plane's NetworkPolicy

`networkPolicy.enabled` keeps port 3180 to `networkPolicy.ingressFrom`, the ingress controller.
`networkPolicy.restrictEgress` also limits what the control plane reaches to DNS and the destinations
`networkPolicy.egress` lists — the database, the forges, the OIDC issuer, the SIEM collector, the trackers,
the threat-intelligence feeds, the mail relay.

**Leave the Kubernetes API server out of that list.** The application refuses the cluster's API service
and, on every address, ports 6443 and 10250 — the API server's usual port and the kubelet's — to every
setting that sends requests. It cannot refuse what it cannot name: kube-proxy translates the service to
the API server's real endpoints, node or control-plane addresses, and a managed cluster that publishes them
on 443 cannot be refused by port. Those addresses
(`kubectl get endpointslices -n default -l kubernetes.io/service-name=kubernetes`) and the nodes' range are
the policy's to keep out. Without `restrictEgress` egress is open; the pod mounts no service-account token,
so a request that reaches the API server is anonymous.

## Prometheus

`/actuator/prometheus` answers the token `secrets.metricsScrapeToken` names, as a bearer — never an anonymous
scrape, and nothing else: without it nobody reads the metrics (`vectispire-rust/ARCHITECTURE.md`, "Metrics").

`metrics.serviceMonitor.enabled` renders a `ServiceMonitor` for the Prometheus Operator, scraping every replica with
the same Secret the control plane reads. Off by default: it needs the operator's resource definitions, which the
chart refuses to render it without (`helm template` needs `--api-versions monitoring.coreos.com/v1/ServiceMonitor`),
and CI's kubeconform has no schema for it, so no CI values file turns it on. Set `metrics.serviceMonitor.labels` to
what your Prometheus selects. Without the operator, the user guide's scrape configuration applies
(`docs-site/administration/monitoring.md`). With `networkPolicy.enabled`, add the Prometheus namespace to
`networkPolicy.ingressFrom`, or the scrape never reaches port 3180.

## Stopping: the grace periods

Kubernetes kills a pod `terminationGracePeriodSeconds` after its SIGTERM — thirty seconds by default, which
cut both processes short. The chart sets both:

- **The control plane, `terminationGracePeriodSeconds: 90`.** The control plane gives the requests
  in flight 35 s (an agent's claim is held open up to 30), then its background jobs 10 s, the changes
  still running for a client that left 15 s, and the built-in worker's container removals 15 s: 75 s.
  The schema refuses less than 75.
- **The agents, `agents.shutdown`.** The agent drains: it claims nothing more and waits up to
  `drainTimeoutSeconds` (60) for its running scans, then interrupts them and reports each as a transient
  failure, which puts the scan back in the queue at once — up to 15 s for those reports. The pod's grace is
  drain + 15 + `marginSeconds` (15), 90 s by default, and the drain is rendered as
  `VECTISPIRE_AGENT_DRAIN_TIMEOUT`: set it here, never in `agents.extraEnv`, where the grace would not
  follow it. With `agents.executor: dind`, the Docker daemon is stopped only once the agent has exited, and
  gets what remains of the grace — at least `marginSeconds` when the agent stops in time. dockerd gives a
  container still running 10 s after its SIGTERM before killing it: keep the margin above that.

## Scan agents

**Outside the cluster (recommended).** The chart deploys nothing for this. Run the agent on a Docker
host, as the installation guide shows, with `VECTISPIRE_URL` set to the Ingress's HTTPS address.

**In the cluster (`agents.enabled: true`).** One pod per agent identity. Each pod has the agent and a
Docker daemon of its own:

- the daemon listens on a Unix socket in a shared `emptyDir`, never on TCP;
- the work directory is a second `emptyDir`, mounted at the same path in both containers;
- **the daemon is a native sidecar** — an init container with `restartPolicy: Always`. Kubernetes starts
  the agent only once the daemon's `startupProbe` (`docker version` on the socket) has succeeded, and at the
  pod's end stops the daemon only after the agent has exited. As an ordinary container beside the agent it
  took SIGTERM at the same instant and stopped the running scanners at once, so the agent's drain had
  nothing left to wait for. A `preStop` hook on the daemon, waiting for the agent, was the alternative: it
  cannot see the agent's process without a shared process namespace — which would put the agent within
  reach of the privileged daemon's container — and the daemon is signalled as soon as the hook returns,
  right or wrong. Native sidecars need Kubernetes 1.29 (on by default; GA in 1.33): the chart's
  `kubeVersion` refuses an older cluster, whose API server would drop the field and leave the pod waiting
  on an init container that never exits.

- `agents.dind.variant: privileged` — `docker:dind` in a **privileged container, which is root on its
  node**. Give these pods:
  - a namespace of their own: created with Pod Security Admission's `privileged` level when
    `agents.createNamespace` is set. In a single namespace you were given (`agents.namespace: ""`,
    `agents.createNamespace: false`), the chart creates nothing, and the pod is admitted only if that
    namespace's level is `privileged` — which also lets any other pod there run privileged. Check with
    `kubectl get namespace <ns> --show-labels`; a `restricted` or `baseline` level refuses it;
  - nodes of their own: `agents.nodeSelector` (or a required node affinity) and `agents.tolerations`,
    matching a tainted node pool. Without both the chart refuses to render
    (`agents.acknowledgeSharedNodes` overrides). Whatever you set, the chart gives the control plane a
    required anti-affinity to every agent pod — any release, any namespace, by the `vectispire.dev/dind`
    label: it holds `ENCRYPTION_KEY`, and never shares a node with a daemon that is root on it. On a
    single node the control plane stays Pending rather than share it;
  - the NetworkPolicy, with what an escaped scanner must not reach in `agents.networkPolicy.excludeCidrs`
    — the cluster's pod, service **and node** ranges, and the database's subnet when it is outside them.
    Empty, or the policy turned off (`agents.networkPolicy.enabled: false`), the chart refuses to render
    (`agents.networkPolicy.acknowledgeClusterReachable` overrides).
    `169.254.0.0/16`, the cloud metadata endpoint's range, and the metadata addresses outside it
    (`100.100.100.200`, `192.0.0.192`, `168.63.129.16`) are excluded whatever the list says.
  - **the ingress controller back, in `agents.networkPolicy.allowTo`, on port 443 only.** The agent
    reaches the control plane through the Ingress, and kube-proxy translates the Ingress's LoadBalancer
    address to a controller pod's before the policy applies — an address in the pod range you just
    excluded. Without an entry the agent never polls. An internal Git host or registry inside an excluded
    range is the same: an `ipBlock` with 443, 22 or both.

    ```yaml
    agents:
      networkPolicy:
        allowTo:
          - namespaceSelector:              # in the same entry: ANDed — these pods, in that namespace
              matchLabels:
                kubernetes.io/metadata.name: ingress-nginx
            podSelector:
              matchLabels:
                app.kubernetes.io/name: ingress-nginx
            ports:
              - port: 443                   # the pod's port, after translation; protocol defaults to TCP
    ```

    **An entry without `ports` is refused**, and so is a port without a number or an entry naming no
    peer. A NetworkPolicy rule without ports opens every port of what it selects: the controller's
    metrics and admission webhook, or every service of a Git host, to whatever escapes a scanner. The
    chart cannot tell an entry meant for all ports from one where they were forgotten, and forgetting is
    the likely case — so it asks rather than keeps the old reading. No shipped example had an entry; one
    written against the release candidate needs its `ports` added before `helm upgrade`. Each entry is a
    rule of its own, so one entry's ports never open another's peer.
  - DNS: port 53 to anywhere, unless `agents.networkPolicy.dnsTo` names your resolvers. The chart does
    not guess them — kube-dns by its labels misses NodeLocal DNSCache (a link-local address) and
    distributions that run their own, and a miss leaves the agent unable to resolve anything. Setting it
    keeps port 53 of every other pod and host out of a scanner's reach.

  Where privileged pods are forbidden, use a Docker host outside the cluster.
- `agents.dind.variant: rootless` — `docker:dind-rootless`. **It does not scan with this release's
  agent.** Under the rootless daemon's user namespace, a scanner running as uid 1000 sees the workspace
  the agent owns as uid 1000 as root's, and cannot read it. Every scanner is then absent from the scan.
  It also needs, on most clusters, either a privileged container or unconfined seccomp and AppArmor with
  an unmasked `/proc`. It renders only with `agents.dind.rootless.acknowledgeUnreadableWorkspaces: true`.

**Without Docker (`agents.executor: kubernetes`, a preview — decision 0045).** Every scanner run is a pod in
`agents.kubernetes.scansNamespace`, a namespace of its own enforcing Pod Security `restricted`; the agent's
service account holds a Role there and nowhere else (pods, `pods/exec` with `create` and `get`, `pods/log`).
No sidecar and no privileged pod: `agents.dind` is not read. The chart refuses to render:

- the scans' namespace equal to the agents' or the release's — the Role reaches every pod in it;
- with the policy on, no `agents.kubernetes.apiServer.cidrs` — the API server's endpoints, which the agent
  calls and which every scan pod is excluded from.

It renders an admission policy that keeps every pod of the scans' namespace on `agents.nodeSelector`, without
`nodeName` and without a token (Kubernetes 1.30 or later; off only with
`agents.kubernetes.admissionPolicy.acknowledgeUnpinnedScanPods`), a deny-all policy for every scan pod, and the agents' egress rules for the ones labelled
`vectispire.dev/network: egress`. The agent refuses to start unless a probe pod, offline and online,
cannot reach the API server — told not to check only when `agents.networkPolicy.enabled` is false. Scan
pods get `agents.kubernetes.scanCpuMillis` and `scanMemoryMiB`. The matcher's database is kept on a claim in
the scans' namespace (`agents.kubernetes.matcherCache`, kept on uninstall), each version copied once and
mounted read-only by matching pods on the agent's node. Image targets are not built yet: see the [installation guide](../../../docs-site/getting-started/installation.md#agents-without-docker).

**`agents.extraEnv` must not set `KUBERNETES_SERVICE_HOST` or `KUBERNETES_SERVICE_PORT`.** A variable of the
pod's spec replaces the one the kubelet provides, and the agent sends its service account's token to that
address. It checks the host against the addresses of `kubernetes.default.svc` and does not start when they
differ, saying so; the agent's pod therefore needs the cluster's DNS (the default `dnsPolicy`).

Create the agent on the **Agents** screen, then store its key:

```bash
kubectl -n vectispire-agents create secret generic vectispire-agent \
  --from-literal=token='<the key shown once>'   # gitleaks:allow
```

## Checking the chart

```bash
scripts/check-chart.sh
```

The `chart` job of `.github/workflows/rust.yml` runs it with Helm 4, by its digest. Every value set under
`ci/` lints `--strict` and renders — no agents, privileged DinD, rootless DinD, a single namespace with the
agents beside the control plane and one account for the schema, and the Kubernetes executor on PostgreSQL —
each given `ci/release-digests.yaml` first, placeholders for the digests the chart leaves empty. Every file
under `ci/refused/` must be refused, each for its own reason, named in the script. The control plane alone and
the single namespace render nothing outside the release's namespace; the owner's password reaches the init
container alone; the images' tags are the chart's `appVersion`.

`scripts/kubernetes-scan-check.sh` installs the chart on k3s with both accounts and runs a scan through the
Kubernetes executor, end to end.

## At a release

`appVersion` and both images' `tag` and `digest` move together, once the release has pushed its images
(`docker buildx imagetools inspect ghcr.io/asmolabs/vectispire:<tag>`). CI fails a chart whose pinned tags
are not its `appVersion`; nothing can check the digests before the images exist, so this is a step of the
release, after the tag. Until then `image.digest` and `agents.image.digest` are empty, and the chart refuses to
render without the digests the release notes name.
