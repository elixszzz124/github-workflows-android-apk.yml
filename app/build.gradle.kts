plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "de.netscorex.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "de.netscorex.app"
        minSdk = 26
        targetSdk = 35
        versionCode = 16
        versionName = "2.4.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}