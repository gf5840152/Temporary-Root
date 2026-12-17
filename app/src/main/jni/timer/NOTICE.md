# timer_p7a.c provenance

`timer_p7a.c` (CVE-2026-98260 posix CPU timer UAF trigger, conf-driven) and
`conf/samsung/samsung-a266m-6.6.127.conf` are taken from Chillet's Laboratory
(formerly TimerRoot), https://github.com/MVN123123123123123/TimerRoot
(MIT for the app code; see that repository's LICENSE). The Samsung profile
pins kernel `6.6.127-android15-8-p387de85-abogkiA266MUBUCDZJ5-4k`
(AP `A266MUBUCDZJ5`, Galaxy A26 SM-A266M, Android 17) and is documented there
as verified in QEMU against the factory boot image.

This fork builds the source as `libtimer.so`; at runtime the Shizuku user
service stages it to `/data/local/tmp/timer`. The Samsung chain late-loads
the ksud of the installed diabl0w/KernelSU Samsung manager
(`me.weishu.kernelsu`, version `samsung-v*`).
