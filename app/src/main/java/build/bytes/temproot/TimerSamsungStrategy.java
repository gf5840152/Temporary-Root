package build.bytes.temproot;

import android.app.ActivityManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.ServiceConnection;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.BatteryManager;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;
import android.os.SystemClock;
import android.system.Os;
import android.system.OsConstants;

import java.io.File;
import java.util.Calendar;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import rikka.shizuku.Shizuku;

/**
 * CVE-2026-98260 (posix CPU timer UAF) Samsung path, via the conf-driven
 * timer binary from Chillet's Laboratory. Unlike DirtyFrag/GhostLock this
 * trigger needs the shell user (tracefs), so it runs through a Shizuku user
 * service. Its profile is pinned to one exact kernel build:
 * Galaxy A26 (SM-A266M) AP A266MUBUCDZJ5, Android 17, kernel
 * 6.6.127-android15-8-p387de85-abogkiA266MUBUCDZJ5-4k, 4K pages.
 * Any other kernel is refused instead of guessing.
 */
public final class TimerSamsungStrategy implements VulnerabilityStrategy {
    private static final String KERNEL_PREFIX =
            "6.6.127-android15-8-p387de85-abogkiA266MUBUCDZJ5-4k";
    private static final String CONF_PATH =
            "/data/local/tmp/timer-conf/samsung-a266m-6.6.127.conf";
    private static final String LOG_PATH = "/data/local/tmp/timer-shell.log";
    private static final String TIMER_BIN_LOG = "/data/local/tmp/timer.log";

    private IShizukuExec service;
    private Shizuku.UserServiceArgs serviceArgs;
    private ServiceConnection serviceConnection;

    @Override
    public String name() {
        return "Samsung TimerUAF (CVE-2026-98260)";
    }

    @Override
    public String infoUrl() {
        return "https://github.com/MVN123123123123123/TimerRoot";
    }

    @Override
    public CompatibilityResult inspectRunningDevice(Context context, String managerPackage,
                                                      IReporter reporter) {
        if (!ExploitRunner.samsungDevice()) {
            return new CompatibilityResult("Unsupported \u2014 not a Samsung device",
                    "The Samsung TimerUAF profile only targets Samsung builds.", false);
        }
        String release = System.getProperty("os.version", "").trim();
        if (!release.startsWith(KERNEL_PREFIX)) {
            return new CompatibilityResult("Unsupported kernel " + release,
                    "This strategy is pinned to kernel " + KERNEL_PREFIX
                            + " (Galaxy A26 SM-A266M, AP A266MUBUCDZJ5, Android 17)."
                            + " Your kernel needs its own profile; the app refuses to"
                            + " fall back to another one.", false);
        }
        long pageSize;
        try {
            pageSize = Os.sysconf(OsConstants._SC_PAGESIZE);
        } catch (Throwable t) {
            pageSize = -1;
        }
        if (pageSize != 4096) {
            return new CompatibilityResult("Unsupported page size " + pageSize,
                    "The bundled profile was derived for 4K pages.", false);
        }
        ApplicationInfo manager = ExploitRunner.resolveManager(
                context, ExploitRunner.SAMSUNG_MANAGER_PACKAGE);
        if (manager == null || !ExploitRunner.hasKsud(manager)
                || !ExploitRunner.isSamsungKsud(context, manager)) {
            String installed = managerVersion(context);
            return new CompatibilityResult("Samsung KernelSU manager required",
                    "Install the diabl0w/KernelSU Samsung build (manager version"
                            + " samsung-v*). The DEFEX/KDP chain late-loads its ksud;"
                            + " other managers are rejected. Currently installed:"
                            + " " + installed + ". Note the Samsung build is signed"
                            + " differently, so uninstall the official KernelSU"
                            + " manager first.", false);
        }
        try {
            if (!Shizuku.pingBinder()) {
                return new CompatibilityResult("Shizuku not running",
                        "This path runs through Shizuku as the shell user. Start"
                                + " Shizuku (e.g. via wireless debugging or rish),"
                                + " then grant this app access in the Shizuku app.", false);
            }
            if (Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED) {
                // Surface Shizuku's authorization dialog from here so the user
                // can grant without hunting for this app in the manager UI.
                try {
                    Shizuku.requestPermission(1001);
                } catch (Throwable ignored) {
                }
                return new CompatibilityResult("Shizuku permission not granted",
                        "Grant Temporary Root access in the Shizuku app"
                                + " (Allow all the time), then check again.", false);
            }
        } catch (Throwable t) {
            return new CompatibilityResult("Shizuku unavailable",
                    "Could not reach the Shizuku binder: " + t.getMessage(), false);
        }
        File timerLib = new File(context.getApplicationInfo().nativeLibraryDir,
                "libtimer.so");
        if (!timerLib.isFile()) {
            return new CompatibilityResult("Check inconclusive",
                    "libtimer.so is missing from this build, so the TimerUAF"
                            + " stage cannot run yet.", false);
        }
        Odds odds = odds(context);
        return new CompatibilityResult("Supported \u2014 exact Samsung profile \u00b7 ~" + odds.score + "%",
                "Kernel, page size, Samsung manager (samsung-v*) and Shizuku all"
                        + " match the bundled profile for " + Build.MODEL + "."
                        + " Wait 2-3 minutes after boot and close background apps"
                        + " first: the race window shrinks while the device is"
                        + " still settling. A failed race can reboot the device;"
                        + " reboot when finished to clear the temporary root"
                        + " (a restart of userspace is not enough)."
                        + odds.detail, true, odds.score);
    }

    private static final class Odds {
        final int score;
        final String detail;

        Odds(int score, String detail) {
            this.score = score;
            this.detail = detail;
        }
    }

    /**
     * Heuristic estimate around the exact-profile base of 50, from measurable
     * device state (same inputs as the GhostLock estimate). The profile being
     * exact for this kernel is what earns the 50; device load moves it.
     */
    private static Odds odds(Context context) {
        int score = 50;
        StringBuilder notes = new StringBuilder();

        ActivityManager am = (ActivityManager) context.getSystemService(Context.ACTIVITY_SERVICE);
        ActivityManager.MemoryInfo mem = new ActivityManager.MemoryInfo();
        am.getMemoryInfo(mem);
        long freeMb = mem.availMem >> 20;
        int d = clamp(Math.round((freeMb - 900) / 210f), -15, 10);
        score += d;
        notes.append(note(d, freeMb + " MB free RAM"));

        PowerManager pm = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
        int thermal = pm.getCurrentThermalStatus();
        d = clamp(8 - thermal * 6, -24, 8);
        score += d;
        notes.append(note(d, "thermal " + thermal));

        long upMin = SystemClock.elapsedRealtime() / 60000;
        d = clamp(8 - Math.round(upMin / 90f), -16, 8);
        score += d;
        notes.append(note(d, "up " + (upMin < 60 ? upMin + " min" : upMin / 60 + " h") + " since boot"));

        BatteryManager bm = (BatteryManager) context.getSystemService(Context.BATTERY_SERVICE);
        int pct = bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY);
        if (pct < 0 || pct > 100) pct = 50;
        d = clamp(Math.round((pct - 30) * 0.15f), -10, 4);
        score += d;
        notes.append(note(d, "battery " + pct + "%"));

        if (pm.isPowerSaveMode()) {
            score -= 8;
            notes.append(note(-8, "battery saver is on \u2014 turn it off"));
        }

        if (pm.isDeviceIdleMode()) {
            score -= 6;
            notes.append(note(-6, "device is in doze \u2014 wake it up first"));
        }

        if (RunLog.unfinishedRun(context) != null) {
            score -= 12;
            notes.append(note(-12, "last run never finished \u2014 reboot before retrying"));
        }

        int hour = Calendar.getInstance().get(Calendar.HOUR_OF_DAY);
        if (hour >= 21 || hour < 8) {
            score += 3;
            notes.append(note(3, "quiet hours \u2014 fewer background apps competing"));
        } else {
            notes.append(note(0, "daytime \u2014 background apps are more active"));
        }

        score = Math.max(5, Math.min(95, score));
        String detail = "\n\nEstimated success ~" + score + "%  (from current device state)"
                + "\n" + notes
                + "  A missed race can panic and reboot the device; reboot before retrying.";
        return new Odds(score, detail);
    }

    private static int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    private static String note(int delta, String text) {
        return String.format(Locale.US, "  %+d  %s%n", delta, text);
    }

    private static String managerVersion(Context context) {
        try {
            String v = context.getPackageManager().getPackageInfo(
                    ExploitRunner.SAMSUNG_MANAGER_PACKAGE, 0).versionName;
            return v == null || v.isEmpty() ? "(unknown)" : v;
        } catch (Throwable t) {
            return "(not installed)";
        }
    }

    @Override
    public int launch(Context context, IReporter reporter) throws Exception {
        CompatibilityResult check = inspectRunningDevice(context, null, reporter);
        if (!check.ok) {
            reporter.report(check.asText() + "\n");
            return 2;
        }
        IShizukuExec exec = bind(context, reporter);
        if (exec == null) return 2;

        String staged = exec.install();
        reporter.report("stage: " + staged + "\n");
        if (staged == null || staged.startsWith("error")) {
            reporter.report("timer staging failed\n");
            return 2;
        }

        // The Samsung chain late-loads the diabl0w ksud from
        // /data/local/tmp/w/ksud (bind-mounted over /system/bin/logcat).
        ApplicationInfo manager = ExploitRunner.resolveManager(
                context, ExploitRunner.SAMSUNG_MANAGER_PACKAGE);
        File ksud = manager == null ? null
                : new File(manager.nativeLibraryDir, "libksud.so");
        if (ksud == null || !ksud.isFile()) {
            ksud = manager == null ? null
                    : new File(manager.nativeLibraryDir, "ksud");
        }
        if (ksud == null || !ksud.isFile()) {
            reporter.report("Samsung ksud not found in the manager\n");
            return 2;
        }
        String ksudOut = exec.exec("mkdir -p /data/local/tmp/w && cp '"
                + ksud.getAbsolutePath() + "' /data/local/tmp/w/ksud"
                + " && chmod 755 /data/local/tmp/w/ksud"
                + " && ls -l /data/local/tmp/w/ksud", 15000);
        reporter.report("ksud: " + ksudOut.trim() + "\n");
        if (ksudOut.contains("error") || ksudOut.contains("No such")) {
            reporter.report("staging ksud failed\n");
            return 2;
        }

        if (suActive(exec)) {
            reporter.report("KernelSU already active (su in u:r:ksu:s0)\n");
            return 0;
        }

        reporter.report("starting Samsung timer stage (conf=" + CONF_PATH + ")\n");
        String started = exec.startTimer();
        reporter.report("timer pid: " + started.trim() + "\n");

        long deadline = System.currentTimeMillis() + 300000;
        long nextProbe = System.currentTimeMillis() + 60000;
        while (System.currentTimeMillis() < deadline) {
            long now = System.currentTimeMillis();
            if (now >= nextProbe) {
                if (suActive(exec)) {
                    reporter.report("KernelSU active: su reports u:r:ksu:s0\n");
                    reporter.report("Reboot the device when finished to clear"
                            + " the temporary root.\n");
                    return 0;
                }
                nextProbe = now + 15000;
            }
            Thread.sleep(500);
        }
        reporter.report("timed out waiting for KernelSU; last log lines:\n");
        reporter.report(exec.exec("tail -n 40 " + LOG_PATH + " " + TIMER_BIN_LOG
                + " 2>/dev/null", 5000));
        reporter.report("Reboot before retrying; do not kill the timer process.\n");
        return 1;
    }

    private boolean suActive(IShizukuExec exec) {
        try {
            return exec.exec("/system/bin/su -c id", 3000).contains("u:r:ksu:s0");
        } catch (Throwable t) {
            return false;
        }
    }

    private IShizukuExec bind(Context context, IReporter reporter) {
        if (service != null) return service;
        try {
            ComponentName component = new ComponentName(context.getPackageName(),
                    ShizukuExecService.class.getName());
            serviceArgs = new Shizuku.UserServiceArgs(component)
                    .daemon(false)
                    .processNameSuffix("temproot_shell")
                    .debuggable(false)
                    .version(1);
            CountDownLatch latch = new CountDownLatch(1);
            IShizukuExec[] holder = new IShizukuExec[1];
            serviceConnection = new ServiceConnection() {
                @Override
                public void onServiceConnected(ComponentName name, IBinder binder) {
                    holder[0] = IShizukuExec.Stub.asInterface(binder);
                    latch.countDown();
                }

                @Override
                public void onServiceDisconnected(ComponentName name) {
                    service = null;
                }
            };
            Shizuku.bindUserService(serviceArgs, serviceConnection);
            if (!latch.await(20, TimeUnit.SECONDS) || holder[0] == null) {
                reporter.report("Shizuku user service did not connect\n");
                return null;
            }
            service = holder[0];
            reporter.report("Shizuku shell service connected\n");
            return service;
        } catch (Throwable t) {
            reporter.report("bind failed: " + t + "\n");
            return null;
        }
    }
}
