# JNA resolves callback names, native methods and structure fields at runtime.
-keep class com.sun.jna.** { *; }
-keep interface com.sun.jna.** { *; }
-keep class * implements com.sun.jna.Callback { *; }
-keep class * extends com.sun.jna.Structure { *; }
-keep class * extends com.sun.jna.ptr.ByReference { *; }
-keepattributes *Annotation*,InnerClasses,EnclosingMethod,Signature

# Optional desktop integrations in JNA.
-dontwarn java.awt.**
-dontwarn javax.swing.**

# Keep the generated UniFFI ABI, including native symbols and callback vtables.
-keep class app.dodoplus.ffi.** { *; }
-keep interface app.dodoplus.ffi.** { *; }
