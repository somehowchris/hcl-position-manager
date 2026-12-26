pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        // Optional local UniFFI AAR output produced by integrations/hpm-app-ffi/scripts/build-android-aar.sh
        flatDir {
            dirs("${rootDir}/core/bridge/libs")
        }
    }
}

rootProject.name = "glacier-ledger-android"

include(":app")
include(":core:glacier-design")
include(":core:bridge")
include(":widgets")
