plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.serialization)
}

val enableUniFfiNative: Boolean =
    (findProperty("hpm.enableUniFfiNative") as String?)?.toBooleanStrictOrNull() ?: false

android {
    namespace = "dev.hpm.glacier.bridge"
    compileSdk = 36

    defaultConfig {
        minSdk = 28
        consumerProguardFiles("consumer-rules.pro")
        buildConfigField("boolean", "UNIFFI_NATIVE_ENABLED", enableUniFfiNative.toString())
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        buildConfig = true
    }

    sourceSets {
        getByName("main") {
            val generatedKotlin = rootProject.file("../../integrations/hpm-app-ffi/generated/kotlin")
            val localAar = file("libs/hpm-app-ffi.aar")
            if (enableUniFfiNative && (generatedKotlin.exists() || localAar.exists())) {
                // Strongly typed direct calls against dev.hpm.glacier.ffi.* (UniFFI 0.31.2)
                java.srcDir("src/uniffi/kotlin")
                if (!localAar.exists() && generatedKotlin.exists()) {
                    java.srcDir(generatedKotlin)
                }
            } else {
                // Offline preview / fixture / unit-test build without native libhpm_app_ffi.so
                java.srcDir("src/stub/kotlin")
            }
        }
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.runtime)
    api(libs.kotlinx.coroutines.core)
    api(libs.kotlinx.coroutines.android)
    api(libs.kotlinx.serialization.json)

    // JNA runtime required only when UniFFI Kotlin bindings are enabled (dev.hpm.glacier.ffi)
    if (enableUniFfiNative) {
        implementation("${libs.jna.get().group}:${libs.jna.get().name}:${libs.jna.get().version}@aar")
    }

    // Pick up prebuilt hpm-app-ffi.aar when staged by integrations/hpm-app-ffi/scripts/build-android-aar.sh
    val localAar = file("libs/hpm-app-ffi.aar")
    if (enableUniFfiNative && localAar.exists()) {
        implementation(files(localAar))
    }

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
}
