// A golden file: one JSON object per line, every field named, written by a driver and read by a Rust test through
// `include_str!` (crates/<crate>/tests/golden/). Not a driver: `java parity/<Driver>.java` compiles it on demand
// (the JDK's multi-file source launcher, JEP 458), so a driver stays runnable with nothing but a JDK.
//
// Values are written as JSON: a String, a Boolean, an Integer or a Long as such, a Double by Double.toString (what
// Jackson writes, and what serde_json reads back to the same f64), a Map in its own order, a List, null, and
// `raw(text)` — a JSON document the JVM wrote, embedded as it is, so that the test can compare it byte for byte
// (`golden::Line::raw`). A string keeps printable characters as they are, so a line reads as text; a control
// character, a format character and a line or paragraph separator are escaped, so nothing in a line is invisible.
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

final class Jsonl {
    private final Path path;
    private final List<String> lines = new ArrayList<>();
    private final Set<String> ids = new HashSet<>();

    /** The golden file `crates/<crate>/tests/golden/<name>`, from `vectispire-rust/` or from the repository's root. */
    Jsonl(String crate, String name) {
        Path here = Path.of("").toAbsolutePath();
        Path root = Files.isDirectory(here.resolve("vectispire-rust/parity")) ? here.resolve("vectispire-rust")
                : Files.isDirectory(here.resolve("parity")) && Files.isDirectory(here.resolve("crates")) ? here
                : null;
        if (root == null) {
            throw new IllegalStateException("run from vectispire-rust/ or from the repository's root, not " + here);
        }
        this.path = root.resolve("crates").resolve(crate).resolve("tests/golden").resolve(name);
    }

    /** A case: `id` first, then its members in the order given (name, value, name, value…). */
    Jsonl add(String id, Object... members) {
        if (!ids.add(id)) {
            throw new IllegalStateException("two cases named " + id + " in " + path);
        }
        Object[] all = new Object[members.length + 2];
        all[0] = "id";
        all[1] = id;
        System.arraycopy(members, 0, all, 2, members.length);
        lines.add(write(obj(all)));
        return this;
    }

    /** Writes the file, replacing what a previous run wrote. */
    void close() {
        try {
            Files.createDirectories(path.getParent());
            Files.writeString(path, String.join("\n", lines) + "\n", StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        System.out.println(lines.size() + " cases -> " + path);
    }

    /** An object of named members, in the order given. */
    static Map<String, Object> obj(Object... members) {
        if (members.length % 2 != 0) {
            throw new IllegalArgumentException("a name without its value");
        }
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < members.length; i += 2) {
            if (m.put((String) members[i], members[i + 1]) != null) {
                throw new IllegalArgumentException("two members named " + members[i]);
            }
        }
        return m;
    }

    /** JSON text the JVM wrote (Jackson's, or a driver's copy of it), embedded unchanged. */
    record Raw(String text) {}

    static Raw raw(String text) { return new Raw(text); }

    static String write(Object v) {
        StringBuilder b = new StringBuilder();
        write(b, v);
        return b.toString();
    }

    private static void write(StringBuilder b, Object v) {
        switch (v) {
            case null -> b.append("null");
            case String s -> string(b, s);
            case Boolean x -> b.append(x);
            case Integer x -> b.append(x);
            case Long x -> b.append(x);
            case Double x -> {
                if (x.isNaN() || x.isInfinite()) throw new IllegalArgumentException("not a JSON number: " + x);
                b.append(Double.toString(x));
            }
            case Raw r -> b.append(r.text());
            case Map<?, ?> m -> {
                b.append('{');
                boolean first = true;
                for (Map.Entry<?, ?> e : m.entrySet()) {
                    if (!first) b.append(',');
                    first = false;
                    string(b, (String) e.getKey());
                    b.append(':');
                    write(b, e.getValue());
                }
                b.append('}');
            }
            case Collection<?> c -> {
                b.append('[');
                boolean first = true;
                for (Object x : c) {
                    if (!first) b.append(',');
                    first = false;
                    write(b, x);
                }
                b.append(']');
            }
            case long[] a -> write(b, Arrays.stream(a).boxed().toList());
            case int[] a -> write(b, Arrays.stream(a).boxed().toList());
            case Object[] a -> write(b, Arrays.asList(a));
            default -> throw new IllegalArgumentException("no JSON for " + v.getClass());
        }
    }

    private static void string(StringBuilder b, String s) {
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                case '\t' -> b.append("\\t");
                case '\r' -> b.append("\\r");
                default -> {
                    int type = Character.getType(c);
                    boolean invisible = c < 0x20 || (c >= 0x7f && c <= 0x9f) || type == Character.FORMAT
                            || type == Character.LINE_SEPARATOR || type == Character.PARAGRAPH_SEPARATOR
                            || (type == Character.SPACE_SEPARATOR && c != ' ')
                            || (Character.isSurrogate(c) && !pairedAt(s, i));
                    if (invisible) {
                        b.append(String.format("\\u%04x", (int) c));
                    } else if (Character.isHighSurrogate(c)) {
                        b.append(c).append(s.charAt(++i));
                    } else {
                        b.append(c);
                    }
                }
            }
        }
        b.append('"');
    }

    private static boolean pairedAt(String s, int i) {
        char c = s.charAt(i);
        return Character.isHighSurrogate(c) && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1));
    }
}
