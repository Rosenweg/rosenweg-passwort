// SPDX-License-Identifier: GPL-3.0-or-later
plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
    // FCM (Etappe 3d) wie rosenweg-basis docs/push.md: ohne google-services.json baut die App
    // trotzdem; Firebase startet dann nicht, Signale kommen ueber die eigene Verbindung.
    id("com.google.gms.google-services") apply false
}
if (file("google-services.json").exists()) apply(plugin = "com.google.gms.google-services")

android {
    namespace = "ch.rosenweg4303.passwort"
    // 37.2 statt flutter.compileSdkVersion (36): commons-rosenweg (über rosenweg_basis) zieht androidx core 1.19 / Compose 1.13, die mindestens 37.1 verlangen
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_25
        targetCompatibility = JavaVersion.VERSION_25
        // rosenweg_basis: flutter_local_notifications braucht es
        isCoreLibraryDesugaringEnabled = true
    }

    defaultConfig {
        applicationId = "ch.rosenweg4303.passwort"
        // Rosenweg-Apps: Android 8 bleibt unterstützt, nicht anheben. Neuere APIs
        // (z. B. setUserAuthenticationParameters ab 30) nur mit SDK_INT-Prüfung.
        minSdk = 26
        targetSdk = flutter.targetSdkVersion
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    // Rosenweg-Signierschluessel nur ueber Umgebungsvariablen (CI-Secrets,
    // siehe rosenweg-basis app.yml). Ohne sie: Debug-Signatur, damit
    // `flutter run --release` und der CI-Bau ohne Schluessel gehen.
    val signierDatei = providers.environmentVariable("SIGNING_STORE_FILE").orNull
    signingConfigs {
        if (signierDatei != null) {
            create("rosenweg") {
                storeFile = file(signierDatei)
                storePassword = providers.environmentVariable("SIGNING_STORE_PASSWORD").get()
                keyAlias = providers.environmentVariable("SIGNING_KEY_ALIAS").get()
                keyPassword = providers.environmentVariable("SIGNING_KEY_PASSWORD").get()
            }
        }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.getByName(if (signierDatei != null) "rosenweg" else "debug")
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_25
    }
}

flutter {
    source = "../.."
}

dependencies {
    // Benachrichtigung (flutter_local_notifications) ueber rosenweg_basis
    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.4")
    // Geraeteschluessel: Abfrage der Bildschirmsperre (Fingerabdruck, Gesicht, PIN)
    implementation("androidx.biometric:biometric:1.4.0")
    // AppCompat-Thema fuer den Fingerabdruck-Dialog von androidx.biometric auf Android 8
    implementation("androidx.appcompat:appcompat:1.8.0")
    // Zwischenablage nach 30 s leeren, auch wenn die App im Hintergrund schlaeft
    implementation("androidx.work:work-runtime:2.12.0")
    // Autofill: Vorschlaege in der Tastatur (Android 11+, InlineSuggestionUi)
    implementation("androidx.autofill:autofill:1.3.0")
    // Passkeys (Etappe 4c): Anbieter fuer Credential Manager (CredentialProviderService, ab Android 14)
    implementation("androidx.credentials:credentials:1.6.0")
    // Autofill: Felderkennung, Browserliste, Herkunft, Digital Asset Links (eingebundener Build, JVM-Tests)
    implementation("ch.rosenweg4303.passwort:autofill-logik")
    // Signale im Hintergrund (PasswortZustellung.kt): eigene MQTT-Verbindung, wenn FCM nicht geht,
    // und die Rosenweg-Anmeldung fuer den Broker-Zugang. Gleiche Fassungen wie rosenweg_basis v0.20.1.
    implementation("ch.rosenweg4303:zustellung:0.2.0")
    implementation("ch.rosenweg4303:cloud:0.18.2")
}
