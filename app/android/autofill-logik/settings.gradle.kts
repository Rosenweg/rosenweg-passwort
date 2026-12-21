// SPDX-License-Identifier: GPL-3.0-or-later
// Reine Kotlin-Logik des Autofill-Dienstes (ohne Android-Typen), damit sie sich auf der
// JVM testen laesst: Browserliste, Herkunft, Felderkennung, Digital Asset Links.
// Die App bindet sie als eingebundenen Build ein (../settings.gradle.kts, includeBuild).
// Allein pruefen: gradle -p app/android/autofill-logik test
pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositories {
        mavenCentral()
    }
}

rootProject.name = "autofill-logik"
