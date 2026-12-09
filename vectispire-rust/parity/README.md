# How the golden values were obtained

Each `*.java` here is a driver run **by hand, on demand**, whose output was pasted into a Rust test
(`tests/java_parity*.rs`, the agent's `tests/fixtures/`, …) with a comment saying which driver wrote it.
They are the record of where a value the Rust tests hold came from: the JVM computed it, the test did not
rewrite the formula.

**Nothing builds or tests with them.** No `build.rs`, `include_str!` or test reads this directory or
`vectispire-java/`, and `.github/workflows/rust.yml` removes `vectispire-java/` before building and
testing (`checks`, `databases`). The values are in the Rust tests; the drivers only explain them.

Two kinds:

- **JDK only** (`Golden.java` and those whose header shows `java parity/<Name>.java` with no classpath):
  they still run with nothing but a JDK 25.
- **Against Java's sources and jars** (`Reports.java`, `Scanners.java`, `Cosign.java`, `Mail.java`,
  `ScanPods.java`, … — their header names the `-cp`/`-sourcepath`): they read
  `vectispire-java/` and `~/.m2`. Once `vectispire-java/` is deleted, run them from a checkout of the
  last Java commit (Java 1.0 final, e.g. `git worktree add <dir> v1.0.0`) — never by copying Java's
  sources back into this tree.

A new parity value for a contract Java fixed (the fingerprint, the audit chain, a stored spelling) is
obtained the same way: a JDK-only driver if it can be, otherwise one run against that checkout.
