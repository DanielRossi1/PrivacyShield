// Native libraries are produced by `cargo ndk` into src/main/jniLibs (see .github/workflows/release.yml).
plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val versionNameProp = (project.findProperty("versionName") as String?) ?: "0.1.0"
val versionCodeProp = (project.findProperty("versionCode") as String?)?.toInt() ?: 1

android {
    namespace = "dev.privacyshield"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.privacyshield"
        minSdk = 26
        targetSdk = 35
        versionCode = versionCodeProp
        versionName = versionNameProp
    }

    signingConfigs {
        create("release") {
            val ks = System.getenv("ANDROID_KEYSTORE_PATH")
            if (ks != null && file(ks).exists()) {
                storeFile = file(ks)
                storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("ANDROID_KEY_ALIAS")
                keyPassword = System.getenv("ANDROID_KEY_PASSWORD")
            } else {
                // No release key configured: fall back to the debug key so the APK is installable.
                val debug = getByName("debug")
                storeFile = debug.storeFile
                storePassword = debug.storePassword
                keyAlias = debug.keyAlias
                keyPassword = debug.keyPassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}
