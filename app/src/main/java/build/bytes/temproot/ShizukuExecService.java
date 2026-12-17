package build.bytes.temproot;

import android.content.Context;
import android.system.Os;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.util.concurrent.TimeUnit;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Runs inside the Shizuku user-service process (uid 2000, u:r:shell:s0).
 * Only three jobs: stage the bundled timer binary + kernel conf from the APK
 * into /data/local/tmp, run shell commands as the shell user, and start the
 * Samsung `fake` stage detached (it parks after success and must never be
 * killed from here).
 */
public class ShizukuExecService extends IShizukuExec.Stub {
    private static final String TIMER_BIN = "/data/local/tmp/timer";
    private static final String CONF_PATH =
            "/data/local/tmp/timer-conf/samsung-a266m-6.6.127.conf";
    private static final String LOG_PATH = "/data/local/tmp/timer-shell.log";
    private static final int MAX_OUTPUT = 65536;

    private static volatile Context serviceContext;

    public ShizukuExecService() {
        if (serviceContext == null) serviceContext = currentApplication();
    }

    public ShizukuExecService(Context context) {
        serviceContext = context;
    }

    private static Context currentApplication() {
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Method m = at.getMethod("currentApplication");
            return (Context) m.invoke(null);
        } catch (Throwable ignored) {
            return null;
        }
    }

    @Override
    public void destroy() {
        System.exit(0);
    }

    @Override
    public String install() {
        Context ctx = serviceContext;
        if (ctx == null) return "error: no service context";
        try (ZipFile zf = new ZipFile(ctx.getPackageCodePath())) {
            long bin = extract(zf, "lib/arm64-v8a/libtimer.so", TIMER_BIN, 0755);
            if (bin < 0) return "error: libtimer.so missing from this build";
            File confParent = new File(CONF_PATH).getParentFile();
            if (!confParent.isDirectory() && !confParent.mkdirs()) {
                return "error: cannot create " + confParent;
            }
            long conf = extract(zf, "assets/timer/samsung-a266m-6.6.127.conf",
                    CONF_PATH, 0644);
            if (conf < 0) return "error: kernel conf missing from this build";
            return "staged timer=" + bin + "B conf=" + conf + "B";
        } catch (Throwable t) {
            return "error: " + t;
        }
    }

    private static long extract(ZipFile zf, String entryName, String dest, int mode)
            throws Exception {
        ZipEntry entry = zf.getEntry(entryName);
        if (entry == null) return -1;
        File out = new File(dest + ".new");
        try (InputStream in = zf.getInputStream(entry);
             FileOutputStream fos = new FileOutputStream(out)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) fos.write(buf, 0, n);
        }
        try {
            Os.chmod(out.getAbsolutePath(), mode);
        } catch (Throwable ignored) {
        }
        // Rename over the old copy: a parked stage may still be executing it.
        File target = new File(dest);
        if (!out.renameTo(target)) {
            target.delete();
            if (!out.renameTo(target)) return -1;
        }
        return target.length();
    }

    @Override
    public String exec(String command, int timeoutMs) {
        return execInternal(command, Math.max(1000, timeoutMs));
    }

    @Override
    public String startTimer() {
        String cmd = "cd /data/local/tmp && (" + TIMER_BIN
                + " --conf " + CONF_PATH
                + " --protocol 3 --samsung fake >" + LOG_PATH + " 2>&1 & echo $!)";
        return execInternal(cmd, 10000);
    }

    private static String execInternal(String command, int timeoutMs) {
        StringBuilder out = new StringBuilder();
        Process p = null;
        try {
            p = new ProcessBuilder("/system/bin/sh", "-c", command)
                    .redirectErrorStream(true).start();
            final Process proc = p;
            Thread reader = new Thread(() -> {
                try (InputStream in = proc.getInputStream()) {
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        synchronized (out) {
                            if (out.length() < MAX_OUTPUT) {
                                out.append(new String(buf, 0, n));
                            }
                        }
                    }
                } catch (Throwable ignored) {
                }
            });
            reader.setDaemon(true);
            reader.start();
            if (!p.waitFor(timeoutMs, TimeUnit.MILLISECONDS)) {
                p.destroyForcibly();
                synchronized (out) {
                    out.append("\n[timeout]");
                }
            }
            reader.join(500);
        } catch (Throwable t) {
            return "error: " + t;
        }
        synchronized (out) {
            return out.toString();
        }
    }
}
