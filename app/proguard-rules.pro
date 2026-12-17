# Shizuku loads ShizukuExecService reflectively by fully-qualified class name
# in its own process; R8 renaming it breaks bindUserService ("user service
# did not connect"). Keep the service, its AIDL interface and the Shizuku API.
-keep class build.bytes.temproot.ShizukuExecService { *; }
-keep class build.bytes.temproot.IShizukuExec { *; }
-keep class build.bytes.temproot.IShizukuExec$Stub { *; }
-keep class rikka.shizuku.** { *; }
-keep class moe.shizuku.** { *; }
