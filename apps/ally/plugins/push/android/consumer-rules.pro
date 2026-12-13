# Tauri's own rules keep a @TauriPlugin class with its commands, and every
# @InvokeArg class. These name the plugin's classes as well, so a release
# build still finds them if those rules change: the Rust half loads
# PushPlugin by name, and the commands' arguments are filled in by name.
-keep class org.faro_project.ally.push.PushPlugin { *; }
-keep class org.faro_project.ally.push.TokenArgs { *; }
-keep class org.faro_project.ally.push.WatchArgs { *; }
