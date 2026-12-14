# Tauri's own rules keep a @TauriPlugin class with its commands, and every
# @InvokeArg class. These name the plugin's classes as well, so a release
# build still finds them if those rules change: the Rust half loads
# KeystorePlugin by name, and the commands' arguments are filled in by name.
-keep class org.faro_project.ally.keystore.KeystorePlugin { *; }
-keep class org.faro_project.ally.keystore.AccountArgs { *; }
-keep class org.faro_project.ally.keystore.SealArgs { *; }
-keep class org.faro_project.ally.keystore.OpenArgs { *; }
