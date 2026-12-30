plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val binding = file("src/main/java/app/dodoplus/ffi/dodo_mobile.kt")
val hasBindings = binding.isFile
val geoIpName = "GeoLite2-Country.mmdb"
val geoIpSource = rootProject.file(
    providers.environmentVariable("DODO_GEOIP_DB").orNull?.takeIf { it.isNotBlank() }
        ?: "${System.getProperty("user.home")}/.config/dodo-plus/$geoIpName"
)

android {
    namespace = "app.dodoplus"
    compileSdk = 36
    defaultConfig {
        applicationId = "app.dodoplus"
        minSdk = 36
        targetSdk = 36
        versionCode = 3
        versionName = "1.1.2-handover"
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
        buildConfigField("boolean", "HAS_MOBILE_CORE", hasBindings.toString())
    }
    if (!hasBindings) sourceSets["main"].java.srcDir("src/stubFfi/java")
    if (!file("src/main/assets/$geoIpName").isFile && geoIpSource.isFile) {
        val geoAssets = layout.buildDirectory.dir("generated/geoip/assets")
        val stageGeoIp = tasks.register<Sync>("stageGeoIp") {
            from(geoIpSource)
            rename { geoIpName }
            into(geoAssets)
        }
        sourceSets["main"].assets.srcDir(geoAssets)
        tasks.named("preBuild") { dependsOn(stageGeoIp) }
    }

    val keystore = providers.environmentVariable("DODO_KEYSTORE_PATH").orNull
        ?.takeIf { it.isNotBlank() }?.let { rootProject.file(it) }
    val storePass = providers.environmentVariable("DODO_KEYSTORE_PASSWORD").orNull
    val alias = providers.environmentVariable("DODO_KEY_ALIAS").orNull
    val keyPass = providers.environmentVariable("DODO_KEY_PASSWORD").orNull
    val releaseSigning = if (keystore?.isFile == true && !storePass.isNullOrBlank() &&
        !alias.isNullOrBlank() && !keyPass.isNullOrBlank()
    ) {
        signingConfigs.create("release") {
            storeFile = keystore
            storePassword = storePass
            keyAlias = alias
            keyPassword = keyPass
        }
    } else {
        signingConfigs.getByName("debug")
    }
    buildTypes {
        release {
            signingConfig = releaseSigning
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    packaging { jniLibs { useLegacyPackaging = false } }
}

kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.1")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.9.1")
    implementation(platform("androidx.compose:compose-bom:2025.06.01"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui-tooling-preview")
    debugImplementation("androidx.compose.ui:ui-tooling")
    implementation("net.java.dev.jna:jna:5.17.0@aar")
    implementation("org.snakeyaml:snakeyaml-engine:3.2")
    testImplementation("junit:junit:4.13.2")
}
