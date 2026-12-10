// Golden values for the pod each run becomes on the Kubernetes executor (decision 0045): **Java's own ScanPods.pod**,
// compiled from vectispire-agent's and vectispire-common's sources, on four runs chosen for their edges — a scanner
// with its entrypoint and a placement; the matcher with a cached database generation, the network, and an affinity
// the agent's node is added to; a plugin with a bounded output, a writable mount, a registry login and no declared
// entrypoint; a cached generation with no node. Each prints `== <case>` then the pod as ObjectNode.toString() writes
// it, which the agent sends to the API server.
//
// The Kubernetes executor cannot run on this machine (no cluster): what is proven here is the manifest, member for
// member; CI's `kubernetes` job runs the Java executor against k3s.
//
// Build and run (the jars of parity/Scanners.java, and commons-compress 1.28.0 for MountArchives):
//   A=vectispire-java/vectispire-agent/src/main/java C=vectispire-java/vectispire-common/src/main/java
//   javac -proc:none -d $OUT -cp "$JARS/*" -sourcepath $A:$C vectispire-rust/parity/ScanPods.java
//   java -cp "$OUT:$JARS/*" ScanPods > vectispire-rust/crates/vectispire-scanning/tests/fixtures/scan-pods.jvm.txt
import com.asmolabs.vectispire.agent.kubernetes.KubernetesExecutor;
import com.asmolabs.vectispire.common.scanning.ContainerRun;
import com.asmolabs.vectispire.common.scanning.ScannerLimits;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

public class ScanPods {

    static final ObjectMapper JSON = new ObjectMapper();
    static final String HELPER = KubernetesExecutor.HELPER_IMAGE;
    static final ScannerLimits LIMITS = new ScannerLimits(2048L * 1024 * 1024, 512, Duration.ofMinutes(15),
            2000L * 1_000_000, ScannerLimits.DEFAULT_OUTPUT_BYTES);

    public static void main(String[] args) throws Exception {
        Class<?> pods = Class.forName("com.asmolabs.vectispire.agent.kubernetes.ScanPods");
        Class<?> source = Class.forName("com.asmolabs.vectispire.agent.kubernetes.ScanPods$MountSource");
        Constructor<?> mountSource = source.getDeclaredConstructor(boolean.class, String.class);
        mountSource.setAccessible(true);
        Method pod = pods.getDeclaredMethod("pod", String.class, ContainerRun.class, KubernetesExecutor.Settings.class,
                long.class, long.class, List.class, long.class, Duration.class, Duration.class);
        pod.setAccessible(true);

        ObjectNode pool = (ObjectNode) JSON.readTree(
                "{\"nodeSelector\":{\"vectispire.dev/agents\":\"true\"},\"tolerations\":[{\"key\":\"dedicated\",\"operator\":\"Exists\"}]}");
        KubernetesExecutor.Settings scanner = new KubernetesExecutor.Settings("vs-scans", "Edge Agent #1", HELPER, "1000:1000",
                Duration.ofMinutes(5), LIMITS, pool, null, null, null);
        ContainerRun syft = ContainerRun.of("anchore/syft@sha256:1288ea4c8b38767b4e620c1e312c8cb26b6e887a99b4f07ab6cd19fc6f225026",
                        List.of("dir:/repo/source/services/api", "-o", "json"),
                        List.of(ContainerRun.Mount.readOnly("/tmp/vectispire-scan-1", "/repo")), "syft (directory SBOM)")
                .runningAs("1000:1000").withEntrypoint(List.of("/syft"));
        print("syft", pod.invoke(null, "vs-syft-directory-sbom-0a1b2c3d4e", syft, scanner, 1000L, 1000L,
                List.of(mountSource.newInstance(false, "")), 12_345L, Duration.ofMinutes(15), Duration.ofSeconds(10)));

        ObjectNode affinity = (ObjectNode) JSON.readTree("{\"affinity\":{\"nodeAffinity\":{\"requiredDuringSchedulingIgnoredDuringExecution\":"
                + "{\"nodeSelectorTerms\":[{\"matchExpressions\":[{\"key\":\"pool\",\"operator\":\"In\",\"values\":[\"scan\"]}]},{}]}}}}");
        KubernetesExecutor.Settings cached = new KubernetesExecutor.Settings("vs-scans", "edge", HELPER, "1000:1000",
                Duration.ofMinutes(5), LIMITS, affinity,
                new KubernetesExecutor.MatcherCache("matcher-cache", Path.of("/var/lib/vectispire/db/generations"), "node-7"),
                "10.43.0.1:443", null);
        ContainerRun grype = ContainerRun.of("anchore/grype@sha256:1e71065c0a4cff3e6bd3b8add525ffac4343eb4971694eb90a31cf6d4d3e85db",
                        List.of("db", "update"),
                        List.of(ContainerRun.Mount.readOnly("/tmp/vectispire-scan-2", "/repo"),
                                ContainerRun.Mount.readOnly("/var/lib/vectispire/db/generations/1764000000000-0a1b2c3d", "/cache"),
                                ContainerRun.Mount.writable("/var/lib/vectispire/db/staging-x", "/staging", 12L * 1024 * 1024 * 1024)),
                        "grype (vulnerability database)")
                .withNetwork().runningAs("1001:1002").withEntrypoint(List.of("/grype"));
        List<Object> grypeMounts = new ArrayList<>();
        grypeMounts.add(mountSource.newInstance(false, ""));
        grypeMounts.add(mountSource.newInstance(true, "1764000000000-0a1b2c3d"));
        grypeMounts.add(mountSource.newInstance(false, ""));
        print("grype", pod.invoke(null, "vs-grype-0a1b2c3d4e", grype, cached, 1001L, 1002L, grypeMounts, 0L,
                Duration.ofSeconds(900), Duration.ofSeconds(1536)));

        KubernetesExecutor.Settings bare = new KubernetesExecutor.Settings("scans", "a", HELPER, "1000:1000",
                Duration.ofSeconds(90), LIMITS, JSON.createObjectNode(), null, null, null);
        ContainerRun plugin = ContainerRun.of("registry.example/acme/scan@sha256:bdf57e528e45e4433820e045b29b4597825a1c9e38353532d90a01445013f82e",
                        List.of("--src", "/repo/source", "--out", "/repo/output/results.sarif"),
                        List.of(ContainerRun.Mount.writable("/tmp/vectispire-scan-3/source", "/repo/source"),
                                ContainerRun.Mount.readOnly("/tmp/vectispire-scan-3/plugins/x-signer/registry-login1", "/trust/registry")),
                        "plugin licences")
                .runningAs("1000:1000")
                .withBoundedOutput(new ContainerRun.BoundedOutput("/repo/output", 1_048_576,
                        "busybox@sha256:bdf57e528e45e4433820e045b29b4597825a1c9e38353532d90a01445013f82e", "results.sarif"))
                .withTimeout(Duration.ofSeconds(120));
        print("plugin", pod.invoke(null, "vs-plugin-licences-0a1b2c3d4e", plugin, bare, 1000L, 1000L,
                List.of(mountSource.newInstance(false, ""), mountSource.newInstance(false, "")), 777L,
                Duration.ofSeconds(120), Duration.ZERO));

        KubernetesExecutor.Settings nodeless = new KubernetesExecutor.Settings("scans", "a", HELPER, "1000:1000",
                Duration.ofMinutes(5), LIMITS, JSON.createObjectNode(),
                new KubernetesExecutor.MatcherCache("cache", Path.of("/db/generations"), ""), null, null);
        ContainerRun match = ContainerRun.of("anchore/grype@sha256:1e71065c0a4cff3e6bd3b8add525ffac4343eb4971694eb90a31cf6d4d3e85db",
                        List.of("sbom:/repo/sbom.json", "-o", "json"),
                        List.of(ContainerRun.Mount.readOnly("/db/generations/1764000000001-ffffffff", "/cache")),
                        "grype (SBOM analysis)")
                .runningAs("1000:1000").withEntrypoint(List.of("/grype"));
        print("nodeless", pod.invoke(null, "vs-grype-sbom-analysis-0a1b2c3d4e", match, nodeless, 1000L, 1000L,
                List.of(mountSource.newInstance(true, "1764000000001-ffffffff")), 0L, Duration.ofMinutes(15), Duration.ZERO));
    }

    static void print(String name, Object pod) {
        System.out.println("== " + name);
        System.out.println(pod);
    }
}
