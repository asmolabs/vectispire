package com.asmolabs.vectispire.common.domain.issues;

import com.asmolabs.vectispire.common.domain.errors.InvalidInputException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * A glob over a repository-relative path, as a standing triage rule names the files it covers (decision 0050
 * §2): {@code **} for any number of directories, {@code *} for any run of characters inside one segment,
 * {@code ?} for one character, and literal segments. Nothing else.
 *
 * <p><b>Not a regular expression, and not compiled into one.</b> The pattern is matched in Java against
 * values a scanner wrote — a path the analysed repository chose — and a regular expression is a denial of
 * service waiting for its input. This matcher walks the pattern's segments against the path's with a table
 * of {@code pattern × path} cells, each segment compared by the same table over its characters: the cost is
 * bounded by the product of the two lengths whatever either holds.
 *
 * <p><b>Refused rather than read leniently</b>: a bracket or a brace ({@code [ab]}, {@code {a,b}}) is not a
 * class or an alternation here, and reading it as a literal would give a person who wrote one a rule that
 * matches something else than they meant — so it is refused, with the reason. So is a {@code **} that is not
 * a whole segment, an empty segment, {@code .} and {@code ..}, a leading {@code /} and a backslash.
 *
 * <p><b>A finding with no path</b> — a vulnerability in a package — has no segment at all: only a pattern that
 * matches nothing, {@code **} alone, covers it. A pattern naming any directory or file does not.
 */
public final class PathGlob {

    /** As long as the issue's own path column: a pattern longer than any stored path names nothing more. */
    public static final int MAX_LENGTH = 500;

    private static final String ANY_DIRECTORIES = "**";

    private final String pattern;
    private final List<String> segments;

    private PathGlob(String pattern, List<String> segments) {
        this.pattern = pattern;
        this.segments = List.copyOf(segments);
    }

    /**
     * @throws InvalidInputException a pattern that is blank, too long, or uses what this matcher does not support,
     *     with a sentence the person who typed it can act on
     */
    public static PathGlob parse(String pattern) {
        if (pattern == null || pattern.isBlank()) {
            throw new InvalidInputException("A rule names the paths it covers: a glob such as src/test/**.");
        }
        String trimmed = pattern.strip();
        if (trimmed.length() > MAX_LENGTH) {
            throw new InvalidInputException("The path glob is longer than " + MAX_LENGTH + " characters.");
        }
        if (trimmed.startsWith("/")) {
            throw new InvalidInputException(
                    "The path glob is relative to the repository: write src/test/** rather than /src/test/**.");
        }
        if (trimmed.indexOf('\\') >= 0) {
            throw new InvalidInputException("The path glob separates directories with /, never with a backslash.");
        }
        for (char reserved : new char[] {'[', ']', '{', '}'}) {
            if (trimmed.indexOf(reserved) >= 0) {
                throw new InvalidInputException("The path glob supports **, * and ? only: \"" + reserved
                        + "\" is neither a character class nor an alternation here.");
            }
        }
        List<String> segments = new ArrayList<>();
        for (String segment : trimmed.split("/", -1)) {
            if (segment.isEmpty()) {
                throw new InvalidInputException("The path glob has an empty segment: no //, and no / at its end.");
            }
            if (segment.equals(".") || segment.equals("..")) {
                throw new InvalidInputException("The path glob names no . or .. segment.");
            }
            if (segment.contains(ANY_DIRECTORIES) && !segment.equals(ANY_DIRECTORIES)) {
                throw new InvalidInputException(
                        "** stands for whole directories and is a segment of its own: write **/test rather than **test.");
            }
            // Two in a row say what one says, and each costs the matcher a column.
            if (segment.equals(ANY_DIRECTORIES) && !segments.isEmpty() && segments.getLast().equals(ANY_DIRECTORIES)) {
                continue;
            }
            segments.add(segment);
        }
        return new PathGlob(trimmed, segments);
    }

    /** The pattern as written, trimmed: what the rule stores and shows. */
    public String pattern() {
        return pattern;
    }

    /**
     * Whether the pattern names a directory: a segment with no wildcard that is followed by another one —
     * {@code src/test/**}, {@code **}{@code /fixtures/*.json}. {@code **}, {@code *} and {@code **}{@code /*.json}
     * name none, and neither does {@code **}{@code /config.json}, whose only literal is a file's name. What a
     * {@code secret} rule must carry (decision 0050 §5): one glob must not settle every leak of a repository.
     */
    public boolean namesADirectory() {
        for (int index = 0; index < segments.size() - 1; index++) {
            if (isLiteral(segments.get(index))) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether the path is covered.
     *
     * @param path a scanner's path, whole — never the column's clipped copy. A leading {@code ./} or {@code /}
     *     is read as the repository's root; null or blank is no path at all, which only {@code **} covers
     */
    public boolean matches(String path) {
        List<String> parts = segmentsOf(path);
        int patternLength = segments.size();
        int pathLength = parts.size();
        // reachable[i][j]: the first i segments of the pattern match the first j of the path.
        boolean[][] reachable = new boolean[patternLength + 1][pathLength + 1];
        reachable[0][0] = true;
        for (int i = 1; i <= patternLength; i++) {
            String segment = segments.get(i - 1);
            boolean anyDirectories = segment.equals(ANY_DIRECTORIES);
            for (int j = 0; j <= pathLength; j++) {
                if (anyDirectories) {
                    // Zero directories, or one more than the cell to the left already allowed.
                    reachable[i][j] = reachable[i - 1][j] || (j > 0 && reachable[i][j - 1]);
                } else {
                    reachable[i][j] = j > 0 && reachable[i - 1][j - 1] && segmentMatches(segment, parts.get(j - 1));
                }
            }
        }
        return reachable[patternLength][pathLength];
    }

    private static List<String> segmentsOf(String path) {
        if (path == null || path.isBlank()) {
            return List.of();
        }
        String relative = path.strip();
        while (relative.startsWith("./")) {
            relative = relative.substring(2);
        }
        while (relative.startsWith("/")) {
            relative = relative.substring(1);
        }
        return Arrays.stream(relative.split("/")).filter(part -> !part.isEmpty()).toList();
    }

    /** {@code *} and {@code ?} inside one segment, by the same bounded table over characters. */
    private static boolean segmentMatches(String glob, String name) {
        int globLength = glob.length();
        int nameLength = name.length();
        boolean[][] reachable = new boolean[globLength + 1][nameLength + 1];
        reachable[0][0] = true;
        for (int i = 1; i <= globLength; i++) {
            char wanted = glob.charAt(i - 1);
            for (int j = 0; j <= nameLength; j++) {
                reachable[i][j] = switch (wanted) {
                    case '*' -> reachable[i - 1][j] || (j > 0 && reachable[i][j - 1]);
                    case '?' -> j > 0 && reachable[i - 1][j - 1];
                    default -> j > 0 && reachable[i - 1][j - 1] && name.charAt(j - 1) == wanted;
                };
            }
        }
        return reachable[globLength][nameLength];
    }

    private static boolean isLiteral(String segment) {
        return segment.indexOf('*') < 0 && segment.indexOf('?') < 0;
    }

    @Override
    public String toString() {
        return pattern;
    }
}
