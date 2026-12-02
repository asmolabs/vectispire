/**
 * **The Plugin Portal serves only what it alone hosts; everything else comes from Maven Central
 * directly.** By default a plugin's whole classpath resolves through `plugins.gradle.org`, which
 * answers most of it with a redirect to `repo.maven.apache.org` — two hosts per file, and the
 * first one answered "Could not find" for `kotlin-stdlib` and the Kotlin plugin's BOM, which
 * Central serves, on CI runners from 2026-11-27 on. Signature verification makes that traffic
 * permanent rather than first-run only: Gradle 9.8 revalidates every cached `.pom.asc` and
 * `.module.asc` with a HEAD on each build, a warm cache included (`buildSrc` alone sends ~140), so a
 * cache hit does not keep a build off the network. The filter is exclusive, so a plugin that moves
 * hosts fails resolution by name here instead of being looked up somewhere unexpected; the files
 * are the same bytes either way and `gradle/verification-metadata.xml` checks them as before.
 *
 * Kept identical in `settings.gradle.kts` and `buildSrc/settings.gradle.kts`: `buildSrc` is a
 * build of its own and does not inherit the root's plugin repositories.
 */
pluginManagement {
    repositories {
        exclusiveContent {
            forRepository { gradlePluginPortal() }
            filter {
                // A plugin id's marker, `<id>:<id>.gradle.plugin`: only the Portal maps ids to modules.
                includeModuleByRegex(".*", ".*\\.gradle\\.plugin")
                // `kotlin-dsl`'s implementation, for `buildSrc`.
                includeGroup("org.gradle.kotlin")
                // Jib publishes its Gradle plugin to the Portal and not to Central.
                includeModule("com.google.cloud.tools", "jib-gradle-plugin")
            }
        }
        mavenCentral()
    }
}

rootProject.name = "vectispire"

/**
 * Three modules, and the reason there are three rather than one.
 *
 * ```
 *   vectispire-core  ──┐
 *                      ├──►  vectispire-common  (domain calculations + scan execution)
 *   vectispire-agent ──┘
 * ```
 *
 * And a fourth that is not part of the product: `vectispire-report-demo`, the demonstration report
 * plugin (decision 0035 §6). It depends on none of the three — a plugin knows the export's schema, not
 * the platform — and ships as an image of its own.
 */
include(
    "vectispire-common",
    "vectispire-core",
    "vectispire-agent",
    "vectispire-report-demo",
)
