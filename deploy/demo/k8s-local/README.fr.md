# Une démonstration sur un Kubernetes local

[English](README.md)

Vectispire 2 sur un cluster Kubernetes qui tourne dans Docker sur votre machine (k3d), installé avec la
[chart Helm](../../helm/vectispire/README.md) comme le ferait un opérateur, avec des données à regarder et un
agent dont les scanners tournent en pods ([décision 0045](../../../docs/architecture/fr/decisions/0045-on-a-cluster-without-docker-agents-run-each-scanner-as-a-pod.md)).

**Une démonstration, jamais une installation.** La base tourne dans le cluster, le certificat vient d'une
autorité que le script fabrique, et chaque secret se trouve dans `vectispire-rust/target/demo-k8s/` sur votre
machine. Pour une vraie installation, suivez le [guide d'installation](../../../docs-site/getting-started/installation.fr.md#kubernetes).

## Ce qu'il faut

- Docker, avec au moins 8 Go de mémoire pour sa machine virtuelle ;
- `k3d`, `helm`, `kubectl` et `python3` — `brew install k3d helm kubectl` ;
- 15 à 25 minutes pour le premier démarrage, surtout pour construire les deux images ; quelques minutes ensuite.

## La lancer

```bash
deploy/demo/k8s-local/k8s-local.sh up
```

`up` fait, dans l'ordre, et peut être relancé :

1. **Le cluster** : k3s à la version sur laquelle la CI teste l'exécuteur Kubernetes, un serveur et deux
   nœuds, et un registre. Un nœud tient lieu de pool des agents : étiqueté `vectispire.dev/agents=true` et
   marqué d'une taint, pour que rien d'autre n'y atterrisse.
2. **ingress-nginx**, dont la chart utilise les annotations. Dans le cluster, CoreDNS répond
   `vectispire.localhost` avec le contrôleur : l'agent joint le plan de contrôle sous le même nom que vous.
3. **Les images** du plan de contrôle et de l'agent, construites depuis ce dépôt et poussées dans le
   registre — la chart ne déploie que par digest. Reconstruites quand le commit a changé.
4. **Un certificat** pour `vectispire.localhost`, signé par une autorité propre à la démonstration.
5. **MySQL** dans le cluster, joignable par le pod du plan de contrôle seul.
6. **La chart**, sans agents, puis **les données** : les comptes de chaque rôle, des dépôts, des projets
   avec leurs checklists, des scans, des issues et des verdicts — les données des captures du guide.
7. **L'agent**, déclaré sur le plan de contrôle avec une clé de signature épinglée, et la chart de nouveau
   avec `agents.executor: kubernetes` : ni Docker ni pod privilégié nulle part.

Ouvrez ensuite <https://vectispire.localhost:8443> dans Chrome ou Firefox, qui résolvent `*.localhost` sans
toucher à `/etc/hosts`. Le certificat est celui de l'autorité de la démo : acceptez l'avertissement, ou faites
confiance à `vectispire-rust/target/demo-k8s/seed-state/ca.pem`.

| Compte | Mot de passe |
|---|---|
| `developer`, `champion`, `auditor`, `audit_reader` | `User-Demo-Password-2026!` |
| `admin`, `lead`, `ciso` (second facteur) | `k8s-local.sh otp admin` affiche le mot de passe et le code du moment |

## Un vrai scan

```bash
deploy/demo/k8s-local/k8s-local.sh scan                      # OWASP NodeGoat
deploy/demo/k8s-local/k8s-local.sh scan https://github.com/…  # ou un autre dépôt public
kubectl --context k3d-vectispire-demo -n vectispire-scans get pods -w
```

L'agent prend le scan et lance un pod par scanner dans `vectispire-scans`, sous Pod Security `restricted`,
sur son propre nœud. Le premier scan télécharge une fois la base du matcher de vulnérabilités (environ 3 Go).

## Les autres commandes

| | |
|---|---|
| `k8s-local.sh status` | les nœuds et les pods |
| `k8s-local.sh reset` | la release et sa base supprimées, le cluster et les images gardés — puis `up` réamorce |
| `k8s-local.sh down` | le cluster et son registre supprimés, le répertoire d'état effacé |

Pendant l'amorçage, le plan de contrôle accepte beaucoup de connexions par minute : l'amorçage connecte chaque compte
qu'il crée depuis l'unique adresse que k3d lui donne. La dernière étape remet le plafond livré — dix par minute —
avant que vous ne l'ouvriez.

`DEMO_HTTPS_PORT` (8443) et `DEMO_REGISTRY_PORT` (5111) changent les ports publiés sur votre machine.
