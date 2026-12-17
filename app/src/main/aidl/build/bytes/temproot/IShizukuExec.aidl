package build.bytes.temproot;

/**
 * Minimal shell-user service used by TimerSamsungStrategy. Runs inside the
 * process Shizuku starts as uid 2000 (u:r:shell:s0), which is the domain the
 * CVE-2026-98260 trigger needs for tracefs access.
 */
interface IShizukuExec {
    void destroy() = 16777114;
    /** Stages libtimer.so and the bundled kernel conf into /data/local/tmp. */
    String install() = 1;
    /** Runs a shell command as the shell user; returns combined output. */
    String exec(String command, int timeoutMs) = 2;
    /** Starts the Samsung `fake` stage detached and returns its pid/output. */
    String startTimer() = 3;
}
