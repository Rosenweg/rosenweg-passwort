// SPDX-License-Identifier: GPL-3.0-or-later
plugins {
    kotlin("jvm") version "2.5.0"
}

group = "ch.rosenweg4303.passwort"
version = "1"

// JVM 25 wie die App (Rosenweg-Entscheid Java 25); laeuft mit JDK 25 oder neuer
java {
    sourceCompatibility = JavaVersion.VERSION_25
    targetCompatibility = JavaVersion.VERSION_25
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_25
    }
}

dependencies {
    // nur der JSON-Leser (ohne Compiler-Plugin) fuer assetlinks.json
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")
    testImplementation(platform("org.junit:junit-bom:6.1.3"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.test {
    useJUnitPlatform()
    testLogging {
        events("failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
