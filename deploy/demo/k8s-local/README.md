# A local Kubernetes demonstration

[Français](README.fr.md)

Vectispire 2 on a Kubernetes cluster that runs in Docker on your machine (k3d), installed with the
[Helm chart](../../helm/vectispire/README.md) as an operator would, with data to look at and an agent
whose scanners run as pods ([decision 0045](../../../docs/architecture/en/decisions/0045-on-a-cluster-without-docker-agents-run-each-scanner-as-a-pod.md)).

**A demonstration, never an installation.** The database runs inside the cluster, the certificate comes
from a CA the script makes, and every secret sits in `vectispire-rust/target/demo-k8s/` on your machine.
For a real installation, follow the [installation guide](../../../docs-site/getting-started/installation.md#kubernetes).

## What you need

- Docker, with at least 8 GB of memory for its VM;
- `k3d`, `helm`, `kubectl` and `python3` — `brew install k3d helm kubectl`;
- 15 to 25 minutes for the first start, most of it building the two images; a few minutes after that.

## Running it

```bash
deploy/demo/k8s-local/k8s-local.sh up
```

`up` does, in order, and can be run again:

1. **The cluster**: k3s at the version CI tests the Kubernetes executor on, one server and two nodes, and a
   registry. One node stands in for the agents' pool: labelled `vectispire.dev/agents=true` and tainted,
   so that nothing else lands there.
2. **ingress-nginx**, whose annotations the chart uses. Inside the cluster, CoreDNS answers
   `vectispire.localhost` with the controller, so the agent reaches the control plane by the same name
   as you do.
3. **The images** of the control plane and the agent, built from this checkout and pushed to the
   registry — the chart deploys by digest only. Rebuilt when the commit moved.
4. **A certificate** for `vectispire.localhost`, from a CA of the demonstration's own.
5. **MySQL** in the cluster, reachable by the control plane's pod alone.
6. **The chart**, without agents, then **the data**: the accounts of every role, repositories, projects
   with their checklists, scans, issues and verdicts — the data the user guide's screenshots are taken
   from.
7. **The agent**, declared on the control plane with a pinned signing key, and the chart again with
   `agents.executor: kubernetes`: no Docker and no privileged pod anywhere.

Then open <https://vectispire.localhost:8443> in Chrome or Firefox, which resolve `*.localhost` without
touching `/etc/hosts`. The certificate is the demo CA's: accept the warning, or trust
`vectispire-rust/target/demo-k8s/seed-state/ca.pem`.

| Account | Password |
|---|---|
| `developer`, `champion`, `auditor`, `audit_reader` | `User-Demo-Password-2026!` |
| `admin`, `lead`, `ciso` (second factor) | `k8s-local.sh otp admin` prints the password and the current code |

## A real scan

```bash
deploy/demo/k8s-local/k8s-local.sh scan                      # OWASP NodeGoat
deploy/demo/k8s-local/k8s-local.sh scan https://github.com/…  # or another public repository
kubectl --context k3d-vectispire-demo -n vectispire-scans get pods -w
```

The agent claims the scan and starts one pod per scanner in `vectispire-scans`, under Pod Security
`restricted`, on its own node. The first scan downloads the vulnerability matcher's database (some
3 GB) once.

## Other commands

| | |
|---|---|
| `k8s-local.sh status` | the nodes and the pods |
| `k8s-local.sh reset` | the release and its database removed, the cluster and the images kept — then `up` seeds again |
| `k8s-local.sh down` | the cluster and its registry removed, the state directory deleted |

While it seeds, the control plane accepts many sign-ins a minute: the seed signs in every account it creates from
the one address k3d gives it. The last step puts the shipped ceiling back — ten a minute — before you open it.

`DEMO_HTTPS_PORT` (8443) and `DEMO_REGISTRY_PORT` (5111) change the ports published on your machine.
