# ProGuard / R8 rules for Glacier Ledger Android (ADR-031)
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# Preserve kotlinx.serialization serializers for hpm-app-core slices and widget JSON
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class dev.hpm.glacier.bridge.**$$serializer { *; }
-keepclassmembers class dev.hpm.glacier.bridge.** {
    *** Companion;
}
-keep,includedescriptorclasses class dev.hpm.glacier.widgets.**$$serializer { *; }
-keepclassmembers class dev.hpm.glacier.widgets.** {
    *** Companion;
}

# Preserve UniFFI generated Kotlin bridge (dev.hpm.glacier.ffi) and JNA native structs
-keep class dev.hpm.glacier.ffi.** { *; }
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.Structure { *; }
