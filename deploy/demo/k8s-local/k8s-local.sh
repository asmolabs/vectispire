#!/bin/sh
# Vectispire 2 on a local Kubernetes, for a demonstration: k3s in Docker (k3d), the chart of deploy/helm/vectispire
# installed as an operator would, the images built from this checkout, a seeded database, and an agent in the
# cluster whose scanners run as pods (the Kubernetes executor, decision 0045).
#
#   deploy/demo/k8s-local/k8s-local.sh up            the cluster, the images, the chart, the data, the agent
#   deploy/demo/k8s-local/k8s-local.sh scan [URL]    one real scan by the agent (default: OWASP NodeGoat)
#   deploy/demo/k8s-local/k8s-local.sh otp [USER]    the current second-factor code of admin, lead or ciso
#   deploy/demo/k8s-local/k8s-local.sh status        what runs
#   deploy/demo/k8s-local/k8s-local.sh reset         the release and its database removed, the cluster and images kept
#   deploy/demo/k8s-local/k8s-local.sh down          the cluster and its registry removed, the state forgotten
#
# Needs Docker (8 GB for its VM at least), k3d, helm, kubectl and python3. `up` can be run again: it keeps the
# cluster, rebuilds the images when the commit moved, and seeds only a database it has not seeded.
#
# A demonstration, never an installation: its database lives in the cluster, its certificate comes from a CA made
# here, and every secret is in target/demo-k8s on this machine. See README.md beside this file.
set -eu

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
rust="$repo/vectispire-rust"

cluster=vectispire-demo
registry=vectispire-demo-registry
registry_port="${DEMO_REGISTRY_PORT:-5111}"
https_port="${DEMO_HTTPS_PORT:-8443}"
namespace=vectispire
release=vectispire
host=vectispire.localhost
state="$rust/target/demo-k8s"
seed_state="$state/seed-state"
default_repository=https://github.com/OWASP/NodeGoat

# The pins this demonstration shares with the suites, read where they are kept rather than copied: the k3s CI runs
# the Kubernetes executor's suite on, and the Playwright image the screenshots' seed runs in.
k3s_image="$(sed -n 's/^image="\(rancher\/k3s:.*\)"$/\1/p' "$rust/scripts/test-kubernetes.sh")"
playwright="$(sed -n 's/^playwright="\(.*\)"$/\1/p' "$rust/scripts/screenshots.sh")"
ingress_nginx_version=4.15.1

kc() { kubectl --context "k3d-$cluster" "$@"; }
say() { echo "k8s-local: $*"; }
fail() {
  echo "k8s-local: $*" >&2
  exit 1
}

need() {
  for tool in "$@"; do
    command -v "$tool" > /dev/null 2>&1 || fail "$tool is not installed (brew install $tool)"
  done
  docker info > /dev/null 2>&1 || fail "Docker does not answer: start it first"
  [ -n "$k3s_image" ] || fail "no k3s image read from vectispire-rust/scripts/test-kubernetes.sh"
  [ -n "$playwright" ] || fail "no Playwright image read from vectispire-rust/scripts/screenshots.sh"
}

random() { python3 -c 'import base64, os, sys; print(base64.b64encode(os.urandom(int(sys.argv[1]))).decode())' "$1"; }

# A value kept in the state directory: made once, the same on every later `up`.
kept() {
  file="$state/$1"
  [ -s "$file" ] || (umask 077 && random "$2" > "$file")
  cat "$file"
}

# Applied rather than created, so that `up` runs again.
secret() {
  name="$1"
  shift
  kc -n "$namespace" create secret generic "$name" "$@" --dry-run=client -o yaml | kc apply -f - > /dev/null
}

# Runs a Node script of the seed in the pinned Playwright image, on k3d's network, reaching the control plane
# through the ingress controller as a browser would — the name pointed at k3d's load balancer, the demo CA trusted.
node_in_cluster_network() {
  lb="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "k3d-$cluster-serverlb")"
  docker run --rm --network "k3d-$cluster" --add-host "$host:$lb" \
    --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -e VECTISPIRE_BASE_URL="https://$host" -e NODE_EXTRA_CA_CERTS=/seed-state/ca.pem \
    "$@"
}

cluster_up() {
  if k3d cluster get "$cluster" > /dev/null 2>&1; then
    k3d cluster start "$cluster" > /dev/null 2>&1 || true
    return
  fi
  say "creating the cluster (k3s ${k3s_image%%@*}, one server, two agents)"
  # Traefik off: the chart's annotations are ingress-nginx's — the agents' long poll and the SBOM's size need them.
  k3d cluster create "$cluster" --image "$k3s_image" --servers 1 --agents 2 \
    --registry-create "$registry:0.0.0.0:$registry_port" \
    -p "$https_port:443@loadbalancer" \
    --k3s-arg "--disable=traefik@server:0" --wait
  # One node stands in for the agents' pool: labelled for their nodeSelector, tainted so that nothing else lands.
  kc label node "k3d-$cluster-agent-1" vectispire.dev/agents=true --overwrite > /dev/null
  kc taint node "k3d-$cluster-agent-1" vectispire.dev/agents=true:NoSchedule --overwrite > /dev/null
}

ingress_up() {
  say "ingress-nginx $ingress_nginx_version"
  helm --kube-context "k3d-$cluster" upgrade --install ingress-nginx ingress-nginx \
    --repo https://kubernetes.github.io/ingress-nginx --version "$ingress_nginx_version" \
    -n ingress-nginx --create-namespace --set controller.service.type=LoadBalancer --wait --timeout 5m > /dev/null
  # Inside the cluster the agent reaches https://vectispire.localhost: CoreDNS answers it with the controller,
  # through the server block k3s imports from coredns-custom.
  ip="$(kc -n ingress-nginx get svc ingress-nginx-controller -o jsonpath='{.spec.clusterIP}')"
  kc -n kube-system apply -f - > /dev/null << EOF
apiVersion: v1
kind: ConfigMap
metadata:
  name: coredns-custom
  namespace: kube-system
data:
  vectispire.server: |
    $host:53 {
      errors
      hosts {
        $ip $host
      }
    }
EOF
  kc -n kube-system rollout restart deployment coredns > /dev/null
  kc -n kube-system rollout status deployment coredns --timeout 2m > /dev/null
}

# The commit the images are built from, and whether they are already in the registry.
images_up() {
  commit="$(git -C "$repo" rev-parse HEAD)"
  tag="$(git -C "$repo" rev-parse --short=12 HEAD)"
  if ! git -C "$repo" diff --quiet HEAD -- vectispire-rust; then
    tag="$tag-dirty"
  fi
  for image in vectispire vectispire-agent; do
    dockerfile="$rust/Dockerfile"
    [ "$image" = vectispire ] || dockerfile="$rust/Dockerfile.agent"
    ref="localhost:$registry_port/$image:$tag"
    if [ "${tag%-dirty}" = "$tag" ] && docker manifest inspect --insecure "$ref" > /dev/null 2>&1; then
      say "$image:$tag already in the registry"
    else
      say "building $image:$tag (the first build takes 15 to 25 minutes)"
      docker build -f "$dockerfile" --build-arg GITHUB_SHA="$commit" -t "$ref" "$repo"
      docker push -q "$ref" > /dev/null
    fi
  done
  control_plane_digest="$(digest_of vectispire)"
  agent_digest="$(digest_of vectispire-agent)"
}

digest_of() {
  docker pull -q "localhost:$registry_port/$1:$tag" > /dev/null
  docker inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "localhost:$registry_port/$1:$tag" \
    | sed -n "s#^localhost:$registry_port/$1@##p" | head -1
}

tls_up() {
  [ -s "$seed_state/tls.crt" ] && return
  say "a CA of the demo's own, and the certificate of $host"
  # OpenSSL 3 from the pinned image: the LibreSSL of macOS writes no subjectAltName from the command line.
  docker run --rm --user "$(id -u):$(id -g)" -v "$seed_state:/seed-state" "$playwright" sh -ec "
    cd /seed-state
    openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 365 \
      -subj '/CN=Vectispire demo CA' -addext 'basicConstraints=critical,CA:TRUE' \
      -addext 'keyUsage=critical,keyCertSign,cRLSign' 2> /dev/null
    openssl req -newkey rsa:2048 -nodes -keyout tls.key -out tls.csr -subj '/CN=$host' 2> /dev/null
    printf 'subjectAltName=DNS:$host\nextendedKeyUsage=serverAuth\n' > tls.ext
    openssl x509 -req -in tls.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 -extfile tls.ext -out tls.crt 2> /dev/null
    rm -f tls.csr tls.ext ca.srl"
}

secrets_up() {
  kc get namespace "$namespace" > /dev/null 2>&1 || kc create namespace "$namespace" > /dev/null
  secret vectispire-database --from-literal=password="$(kept db-password 24)" \
    --from-literal=root-password="$(kept db-root-password 24)"
  secret vectispire-keys --from-literal=encryption-key="$(kept encryption-key 32)" \
    --from-literal=bootstrap-password="$(kept bootstrap-password 18)"
  kc -n "$namespace" create secret tls vectispire-tls --cert="$seed_state/tls.crt" --key="$seed_state/tls.key" \
    --dry-run=client -o yaml | kc apply -f - > /dev/null
  secret vectispire-agent-ca --from-file=ca.pem="$seed_state/ca.pem"
}

mysql_up() {
  say "MySQL in the cluster"
  kc -n "$namespace" apply -f "$here/mysql.yaml" > /dev/null
  kc -n "$namespace" rollout status deployment mysql --timeout 5m > /dev/null
}

chart_up() {
  agents="$1"
  # The agents' scanners may reach the Internet, nothing of the cluster: the pod and service ranges of k3s and the
  # Docker network the nodes and the registry live on. The agent alone reaches the API server, at its endpoints.
  docker_net="$(docker network inspect "k3d-$cluster" -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' | tr ' ' '\n' | grep -m1 '\.')"
  api_cidrs="$(kc get endpointslices -n default -l kubernetes.io/service-name=kubernetes \
    -o jsonpath='{range .items[*].endpoints[*].addresses[*]}"{}/32",{end}' | sed 's/,$//')"
  # **While seeding only**, a sign-in ceiling the seed cannot reach: it signs in every account it creates, all from
  # the one address k3d's load balancer gives it, and the shipped ten a minute refused the sixth (429). The last
  # `helm upgrade`, the agent's, renders values.yaml's list again: the demonstration runs on the shipped ceiling.
  env_override=
  if [ "${2:-}" = seeding ]; then
    env_override='[{"name":"VECTISPIRE_INSTANCE_NAME","value":"Démo"},{"name":"VECTISPIRE_SECURITY_LOGIN_ATTEMPTS_PER_WINDOW","value":"1000"}]'
  fi
  say "the chart (agents: $agents${2:+, $2})"
  helm --kube-context "k3d-$cluster" upgrade --install "$release" "$repo/deploy/helm/vectispire" -n "$namespace" \
    -f "$here/values.yaml" \
    --set image.repository="$registry:$registry_port/vectispire" --set image.tag="$tag" \
    --set image.digest="$control_plane_digest" \
    --set agents.image.repository="$registry:$registry_port/vectispire-agent" --set agents.image.tag="$tag" \
    --set agents.image.digest="$agent_digest" \
    --set publicUrl="https://$host:$https_port" \
    --set agents.enabled="$agents" \
    --set-json "agents.networkPolicy.excludeCidrs=[\"10.42.0.0/16\",\"10.43.0.0/16\",\"$docker_net\"]" \
    --set-json "agents.kubernetes.apiServer.cidrs=[$api_cidrs]" \
    ${env_override:+--set-json "extraEnv=$env_override"} \
    --wait --timeout 10m > /dev/null
}

# `helm --wait` sees the pod ready; ingress-nginx learns of it a moment later and answers 503 until then — the seed's
# first sign-in met that once. Waited for here on the path the seed and the browser take.
reachable() {
  tries=0
  until [ "$(curl -sk -o /dev/null -w '%{http_code}' --resolve "$host:$https_port:127.0.0.1" \
    "https://$host:$https_port/actuator/health")" = 200 ]; do
    tries=$((tries + 1))
    [ "$tries" -le 60 ] || fail "https://$host:$https_port/actuator/health never answered 200"
    sleep 2
  done
}

seed_up() {
  reachable
  [ -f "$state/seeded" ] && return
  # The seed creates accounts and cannot run twice on one database: an interrupted one is started over on a new one.
  [ -f "$state/seeding" ] && fail "an earlier seed stopped halfway: run \`$0 reset\`, then \`$0 up\` again"
  touch "$state/seeding"
  say "seeding the demonstration's data (accounts, repositories, projects, checklists, issues)"
  e2e="$rust/e2e"
  node_in_cluster_network -e VECTISPIRE_E2E_USERNAME=admin -e VECTISPIRE_E2E_PASSWORD="$(cat "$state/bootstrap-password")" \
    -v "$e2e:/work" -v "$seed_state:/seed-state" -w /work "$playwright" node screenshots/seed.mjs --phase=pre
  node_in_cluster_network -e VECTISPIRE_DEMO_CA_FILE=/seed-state/ca.pem \
    -v "$e2e:/work" -v "$seed_state:/seed-state" -v "$repo/docs-site/assets/asvs:/asvs:ro" -w /work \
    "$playwright" node screenshots/seed.mjs --phase=api
  # The scans, findings and issues a real installation would have gathered over weeks, written as SQL.
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e VECTISPIRE_BASE_URL="https://$host" \
    -e ENCRYPTION_KEY="$(cat "$state/encryption-key")" \
    -v "$e2e:/work" -v "$seed_state:/seed-state" -v "$rust/test-fixtures:/fixtures:ro" -w /work \
    "$playwright" node screenshots/seed.mjs --phase=sql > "$state/seed.sql"
  kc -n "$namespace" exec -i deploy/mysql -- sh -c 'MYSQL_PWD="$MYSQL_PASSWORD" mysql -uvectispire vectispire' \
    < "$state/seed.sql"
  touch "$state/seeded"
  rm -f "$state/seeding"
}

agent_up() {
  if [ ! -s "$seed_state/agent.json" ]; then
    node_in_cluster_network -v "$here:/demo:ro" -v "$seed_state:/seed-state" "$playwright" \
      node /demo/register-agent.mjs --declare
  fi
  field() { python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$seed_state/agent.json" "$1"; }
  secret vectispire-agent --from-literal=token="$(field token)" --from-literal=signing-key="$(field signingKey)"
}

up() {
  need k3d helm kubectl python3 git
  mkdir -p "$seed_state"
  chmod 700 "$state"
  cluster_up
  ingress_up
  images_up
  tls_up
  secrets_up
  mysql_up
  chart_up false seeding
  seed_up
  agent_up
  chart_up true
  say "ready"
  summary
}

summary() {
  cat << EOF

  Open          https://$host:$https_port   (Chrome or Firefox; trust $seed_state/ca.pem or accept the warning)
  Accounts      developer, champion, auditor, audit_reader   password User-Demo-Password-2026!
                admin, lead, ciso (second factor)            $0 otp admin
  A real scan   $0 scan            and watch: kubectl --context k3d-$cluster get pods -A -w
  Remove it     $0 down
EOF
}

scan() {
  need kubectl python3
  url="${1:-$default_repository}"
  node_in_cluster_network -v "$here:/demo:ro" -v "$seed_state:/seed-state" "$playwright" \
    node /demo/register-agent.mjs --scan "$url"
  say "the scan pods appear in $release-scans: kubectl --context k3d-$cluster -n $release-scans get pods -w"
}

otp() {
  user="${1:-admin}"
  python3 - "$seed_state/.screenshots-accounts.json" "$user" << 'EOF'
import base64, hashlib, hmac, json, struct, sys, time
accounts = json.load(open(sys.argv[1]))
account = accounts.get(sys.argv[2]) or sys.exit(f"no second factor recorded for {sys.argv[2]}")
key = base64.b32decode(account["secret"] + "=" * (-len(account["secret"]) % 8))
mac = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
o = mac[-1] & 0x0F
print(f"{account['username']}  password {account['password']}  code {(struct.unpack('>I', mac[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}")
EOF
}

status() {
  kc get nodes -o wide
  kc get pods -n ingress-nginx -o wide
  kc get pods -n "$namespace" -o wide
  kc get pods -n "$release-scans" -o wide 2> /dev/null || true
}

# The namespace — the database, the release, its Secrets — removed, and what the seed and the agent recorded
# forgotten; the cluster, the registry and its images, the certificate and the generated keys are kept.
reset() {
  kc delete namespace "$namespace" "$release-scans" --ignore-not-found --wait > /dev/null
  rm -f "$state/seeded" "$state/seeding" "$state/seed.sql" "$seed_state/.screenshots-accounts.json" \
    "$seed_state/.seed-context.json" "$seed_state/agent.json"
  say "reset: run \`$0 up\` to install and seed again"
}

down() {
  k3d cluster delete "$cluster"
  rm -rf "$state"
}

case "${1:-}" in
  up) up ;;
  scan) scan "${2:-}" ;;
  otp) otp "${2:-}" ;;
  status) status ;;
  reset) reset ;;
  down) down ;;
  *) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
