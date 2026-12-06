# Keep UniFFI JNA structures and kotlinx.serialization DTOs (package dev.hpm.glacier.ffi per uniffi.toml)
-keep class dev.hpm.glacier.ffi.** { *; }
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.Structure { *; }
-keepattributes *Annotation*, InnerClasses
-dontnote com.sun.jna.**
