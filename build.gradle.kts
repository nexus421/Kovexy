import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.5.0"
    kotlin("plugin.serialization") version "2.5.0"
    id("com.gradleup.shadow") version "9.6.1"
}

group = "bayern.kickner"
version = "0.8.0"

repositories {
    mavenCentral()
    maven {
        name = "nexus421MavenReleases"
        url = uri("https://maven.kickner.bayern/releases")
    }
}

val ktorVersion = "3.6.3"
val exposedVersion = "1.6.2"

// Exact versions of every dependency, transitive ones included, are pinned in gradle.lockfile.
// Update it after a version change, see docs/development.md "Updating dependencies".
dependencyLocking {
    lockAllConfigurations()
}

// Ktor's engine talks to Jetty's core, but brings Jetty's servlet layer along. No class Kovexy reaches uses it
configurations.configureEach {
    listOf("org.eclipse.jetty.ee10", "org.eclipse.jetty.ee10.websocket", "jakarta.servlet").forEach { exclude(group = it) }
    exclude(group = "io.ktor", module = "ktor-server-servlet-jakarta")
}

dependencies {
    implementation("bayern.kickner:Klogger:0.5.0")

    implementation("io.ktor:ktor-server-core:$ktorVersion")
    implementation("io.ktor:ktor-server-jetty-jakarta:$ktorVersion")
    // Everything towards the backends, the version Ktor's Jetty engine brings, see proxy/BackendClients.kt
    implementation("org.eclipse.jetty:jetty-client:12.1.16")
    implementation("org.eclipse.jetty.websocket:jetty-websocket-core-client:12.1.16")
    implementation("io.ktor:ktor-server-websockets:$ktorVersion")
    implementation("io.ktor:ktor-server-html-builder:$ktorVersion")
    // Kovexy's own requests to the outside, over the JDK's client, see OutgoingRequests.kt
    implementation("io.ktor:ktor-client-core:$ktorVersion")
    implementation("io.ktor:ktor-client-java:$ktorVersion")
    implementation("org.jetbrains.kotlinx:kotlinx-html-jvm:0.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")

    implementation("org.shredzone.acme4j:acme4j-client:5.1.0")

    implementation("org.jetbrains.exposed:exposed-core:$exposedVersion")
    implementation("org.jetbrains.exposed:exposed-jdbc:$exposedVersion")
    implementation("org.xerial:sqlite-jdbc:3.55.0.0")

    // The BOM keeps every BouncyCastle module (bcpkix pulls bcutil and bcprov) on the same release
    implementation(platform("org.bouncycastle:bc-jdk18on-bom:1.87"))
    implementation("org.bouncycastle:bcprov-jdk18on")
    implementation("org.bouncycastle:bcpkix-jdk18on")

    testImplementation(kotlin("test"))
    testImplementation("io.ktor:ktor-server-test-host:$ktorVersion")
    testImplementation("io.ktor:ktor-server-cio:$ktorVersion")
    testImplementation("io.ktor:ktor-client-cio:$ktorVersion")
    testImplementation("io.ktor:ktor-client-websockets:$ktorVersion")
    // Fuzz tests (src/test/kotlin/bayern/kickner/kovexy/fuzz), see docs/development.md "Fuzz tests"
    testImplementation("com.code-intelligence:jazzer-junit:0.30.0")
}

kotlin {
    // The vendor is pinned as well, so toolchain resolution cannot substitute another distribution
    jvmToolchain {
        languageVersion.set(JavaLanguageVersion.of(25))
        vendor.set(JvmVendorSpec.AMAZON)
    }

    // Built with Corretto 25, but the JAR runs on the OpenJDK 21 that Debian 13 ships
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_21)
        freeCompilerArgs.addAll("-Xjdk-release=21")
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(21)
}

tasks.shadowJar {
    archiveFileName.set("kovexy.jar")
    // Kovexy runs on Linux, SQLite brings libraries for every system
    exclude("org/sqlite/native/Windows/**", "org/sqlite/native/Mac/**", "org/sqlite/native/FreeBSD/**", "org/sqlite/native/Linux-Android/**")
    // Shadow's default EXCLUDE drops duplicates before the transformers see them: the service files for
    // mergeServiceFiles() and the Kotlin module files for Shadow's KotlinModuleMetadataTransformer
    duplicatesStrategy = DuplicatesStrategy.INCLUDE
    mergeServiceFiles()
    filesNotMatching(listOf("META-INF/services/**", "META-INF/*.kotlin_module")) {
        duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    }
    manifest {
        // SQLite loads a native library, from Java 24 on that prints a warning without this permission
        attributes("Main-Class" to "bayern.kickner.kovexy.MainKt", "Enable-Native-Access" to "ALL-UNNAMED")
    }
}

/**
 * Writes `BuildConfig.kt` with the version from this script and the time of the build. The file lives under
 * `build/` and is therefore not versioned. The timestamp is taken when the task runs, so the task is never
 * up to date and the file is rewritten on every build.
 */
abstract class GenerateBuildConfig : DefaultTask() {
    @get:Input
    abstract val version: Property<String>

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    init {
        outputs.upToDateWhen { false }
    }

    @TaskAction
    fun generate() {
        val file = outputDir.get().file("bayern/kickner/kovexy/BuildConfig.kt").asFile
        file.parentFile.mkdirs()
        file.writeText(
            """
            |package bayern.kickner.kovexy
            |
            |/** Generated by Gradle on every build (see build.gradle.kts). Do not edit, do not commit. */
            |object BuildConfig {
            |    /** The `version` from build.gradle.kts. */
            |    const val VERSION = "${version.get()}"
            |
            |    /** Time of the build as Unix timestamp in milliseconds. */
            |    const val BUILD_TIME = ${System.currentTimeMillis()}L
            |}
            |""".trimMargin()
        )
    }
}

val generateBuildConfig = tasks.register<GenerateBuildConfig>("generateBuildConfig") {
    version.set(project.version.toString())
    outputDir.set(layout.buildDirectory.dir("generated/buildConfig/kotlin"))
}

// Registering the task as source directory makes compileKotlin (and with it test) depend on it
kotlin.sourceSets.main {
    kotlin.srcDir(generateBuildConfig)
}

tasks.test {
    useJUnitPlatform()
    // The ACME integration tests start Pebble, see PebbleAcmeTest. Without it they are skipped.
    System.getenv("KOVEXY_PEBBLE")?.let { environment("KOVEXY_PEBBLE", it) }
    // JAZZER_FUZZ=1 turns the regression run of the fuzz tests into real fuzzing, see ParserFuzzTest
    System.getenv("JAZZER_FUZZ")?.let { environment("JAZZER_FUZZ", it) }
    testLogging {
        events("failed", "skipped")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}

// Local development: proxy on 18080 and 18443, admin UI on 18000, demo backends, data in build/dev
tasks.register<JavaExec>("devRun") {
    group = "application"
    description = "Runs Kovexy with demo backends: proxy on 18080 (plain) and 18443 (TLS), admin UI on http://localhost:18000, data in build/dev."
    classpath = sourceSets["test"].runtimeClasspath
    mainClass.set("bayern.kickner.kovexy.dev.DevServerKt")
    workingDir = projectDir
}
