//
//  powercuff.m
//

#import "powercuff.h"
#import "remote_objc.h"
#import "../TaskRop/RemoteCall.h"
#import "../kexploit/terminus_duo_selftest.h"
#import "../kexploit/terminus_sbx.h"
#import "../kexploit/vnode.h"
#import <stdio.h>
#import <string.h>
#import <unistd.h>
#import <fcntl.h>
#import <sys/stat.h>
#import <mach/mach_time.h>
#import <dispatch/dispatch.h>
#import "../LogTextView.h"
#import <Foundation/Foundation.h>
#import <errno.h>
#import <signal.h>
#include <notify.h>

static bool valid_level(const char *level) {
    if (!level) return false;
    return (!strcmp(level, "off") || !strcmp(level, "nominal") ||
            !strcmp(level, "light") || !strcmp(level, "moderate") ||
            !strcmp(level, "heavy"));
}

bool powercuff_apply(const char *level)
{
    if (!valid_level(level)) {
        printf("[POWERCUFF] invalid level '%s', defaulting to nominal\n", level ? level : "(null)");
        level = "nominal";
    }
    printf("[POWERCUFF] === entry === target=%s\n", level);

    // iOS 27: a Duo session of its own. thermalmonitord's main thread runs a
    // CFRunLoop with a 5 s timer, so it is reached within the engine's 10 s
    // wait, and the engine's breaks keep that loop served while it is held.
    const bool duo = TerminusDuoRemoteCallSupported();
    if (duo) {
        NSString *duoError = nil;
        void (^duoLogger)(NSString *) = log_verbose_enabled()
            ? ^(NSString *line) { if (line.length) log_user("%s\n", line.UTF8String); }
            : nil;
        if (!TerminusDuoGeneralSessionStartForProcessWithLogger(@"thermalmonitord",
                                                                duoLogger, &duoError)) {
            log_user("[POWERCUFF] Couldn't connect to thermalmonitord (%s).\n",
                     duoError.UTF8String ?: "Duo session failed");
            return false;
        }
    }
    // Match the v1.3.6 arm count for this daemon without changing the
    // launchd-oriented default or the shared RemoteCall safety checks.
    if (!duo) remote_call_set_next_init_target_threads("thermalmonitord", 2);
    if (!duo && init_remote_call("thermalmonitord", false) != 0) {
        printf("[POWERCUFF] init_remote_call(thermalmonitord) failed\n");
        return false;
    }

    bool ok = false;
    int daemonPid = remote_call_current_pid();
    long thermalBefore = (long)NSProcessInfo.processInfo.thermalState;
    long thermalAttached = -1;
    do {
        uint64_t cls = r_class("CPMSHelper");
        if (!cls) { printf("[POWERCUFF] CPMSHelper class missing - wrong process?\n"); break; }
        printf("[POWERCUFF] CPMSHelper=0x%llx\n", cls);
        usleep(50000);

        uint64_t helper = r_msg2(cls, "sharedInstance", 0, 0, 0, 0);
        if (!helper) { printf("[POWERCUFF] +sharedInstance returned nil\n"); break; }
        printf("[POWERCUFF] helper=0x%llx\n", helper);
        usleep(50000);

        uint64_t product = r_ivar_value(helper, "productObj");
        if (!product) { printf("[POWERCUFF] productObj ivar is nil - daemon not done with initProduct: yet\n"); break; }
        printf("[POWERCUFF] product=0x%llx\n", product);
        usleep(50000);

        if (!r_responds(product, "putDeviceInThermalSimulationMode:")) {
            printf("[POWERCUFF] product does not respond to putDeviceInThermalSimulationMode:\n");
            break;
        }
        usleep(50000);

        uint64_t modeStr = r_cfstr(level);
        if (!modeStr) { printf("[POWERCUFF] CFString create failed\n"); break; }
        // r_alloc_str doesn't check its remote write: read the string back
        // before it reaches the mutating call.
        char echo[32] = {0};
        if (!r_read_nsstring(modeStr, echo, sizeof(echo)) || strcmp(echo, level) != 0) {
            printf("[POWERCUFF] mode string read back as '%s', expected '%s' - not sending it\n", echo, level);
            break;
        }

        printf("[POWERCUFF] -[CommonProduct putDeviceInThermalSimulationMode:'%s']\n", level);
        r_msg2(product, "putDeviceInThermalSimulationMode:", modeStr, 0, 0, 0);
        // Applied only when the call verifiably completed. A lost reply may
        // or may not have run: report failure rather than "applied" (a
        // re-apply sets the same mode, so retrying it is harmless).
        ok = r_last_call_ok();
        // Observation window while still attached: compared with the state
        // after teardown, it tells "never took effect" from "lost when Cyanide
        // detached" (e.g. thermalmonitord restarting). Not a settle: 1.3.6
        // settled before each message, as r_msg2 still does.
        usleep(1000000);
        thermalAttached = (long)NSProcessInfo.processInfo.thermalState;
        // modeStr is not released, as in 1.3.6: whether this private method
        // retains its argument is unknown. One small string per apply.
        printf("[POWERCUFF] %s: %s\n", ok ? "call completed" : "result unknown (reply lost)", level);
    } while (0);

    if (duo) TerminusDuoGeneralSessionStop();
    else destroy_remote_call();

    // Check that it took. A restarted thermalmonitord has forgotten the
    // simulated level: that is a failure. An unchanged public thermal state is
    // not conclusive on its own (it may lag or already match), so it's
    // reported, not counted against the result.
    if (ok) {
        usleep(1500000);
        int alive = daemonPid > 0 ? kill(daemonPid, 0) : -1;
        bool running = alive == 0 || errno == EPERM;
        long thermalAfter = (long)NSProcessInfo.processInfo.thermalState;
        static const char *names[] = { "nominal", "fair", "serious", "critical" };
        #define PC_NAME(v) ((v) >= 0 && (v) < 4 ? names[(v)] : "?")
        const char *outcome = !running ? "thermalmonitord GONE after detaching - the level is lost"
            : thermalAfter != thermalBefore ? "effect observed"
            : thermalAttached != thermalBefore ? "effect seen while attached, LOST after detaching"
            : "call completed, effect not confirmed (thermal state unchanged)";
        printf("[POWERCUFF] check: pid %d %s; thermal state before %s, attached %s, after detach %s -> %s\n",
               daemonPid, running ? "running" : "gone", PC_NAME(thermalBefore), PC_NAME(thermalAttached),
               PC_NAME(thermalAfter), outcome);
        log_user("[POWERCUFF] %s: %s (system thermal state %s).\n", level, outcome, PC_NAME(thermalAfter));
        #undef PC_NAME
        if (!running) ok = false;
    }
    return ok;
}


#pragma mark - LPM CPU uncap (Tier 1: Persistent testDefaults + Tier 2: 5-layer Duo)

static NSString * const kLPMTestDefaultsDir   = @"/private/var/root/Library/Preferences";
static NSString * const kLPMTestDefaultsPlist = @"/private/var/root/Library/Preferences/com.apple.powerexperienced.test.devicecontext.plist";
static const char *kLPMTestDefaultsNotify     = "com.apple.powerexperienced.testdevicecontext.changed";

static long lpm_read_notify_lpm_state(bool *okOut) {
    int token = 0;
    uint64_t state = 0;
    bool ok = false;
    long val = -1;
    if (notify_register_check("com.apple.system.lowpowermode", &token) == 0) {
        if (notify_get_state(token, &state) == NOTIFY_STATUS_OK) {
            val = (long)(state & 0xffffffffULL);
            ok = true;
        }
        notify_cancel(token);
    }
    if (okOut) *okOut = ok;
    return val;
}

static void lpm_duo_report(NSString *line) {
    if (!line.length) return;
    printf("%s\n", line.UTF8String);
    log_user("%s\n", line.UTF8String);
}

static bool lpm_write_all(int fd, const uint8_t *bytes, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, bytes + off, len - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return false;
        }
        off += (size_t)w;
    }
    return true;
}

static bool lpm_write_test_devicecontext_plist(NSDictionary *dict, NSString **errOut) {
    NSString *sbxErr = nil;
    if (!terminus_sbx_escape(&sbxErr)) {
        if (errOut) *errOut = [NSString stringWithFormat:@"sandbox escape 失败: %@", sbxErr ?: @"unknown"];
        return false;
    }
    (void)terminus_sbx_grant_path(kLPMTestDefaultsDir.UTF8String, NULL);
    (void)terminus_sbx_grant_path(kLPMTestDefaultsPlist.UTF8String, NULL);

    NSError *serErr = nil;
    NSData *outData = [NSPropertyListSerialization dataWithPropertyList:(dict ?: @{})
                                                                format:NSPropertyListBinaryFormat_v1_0
                                                               options:0
                                                                 error:&serErr];
    if (!outData.length) {
        if (errOut) *errOut = [NSString stringWithFormat:@"plist 序列化失败: %@", serErr.localizedDescription ?: @"unknown"];
        return false;
    }

    const char *path = kLPMTestDefaultsPlist.UTF8String;
    const char *dirPath = kLPMTestDefaultsDir.UTF8String;
    struct stat orig = {0};
    bool exists = (lstat(path, &orig) == 0);
    if (!exists && errno != ENOENT) {
        if (errOut) *errOut = [NSString stringWithFormat:@"lstat 目标 plist 失败 errno=%d", errno];
        return false;
    }

    if (exists) {
        NSData *existingData = [NSData dataWithContentsOfFile:kLPMTestDefaultsPlist];
        if (existingData.length) {
            NSString *bak = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/powerexperienced.test.devicecontext.plist.bak"];
            [existingData writeToFile:bak atomically:YES];
        }

        uid_t me = getuid();
        (void)vnode_apfs_chmod(path, (mode_t)(orig.st_mode | S_IROTH | S_IWOTH));
        (void)vnode_apfs_chown(path, me, orig.st_gid);

        bool wrote = false;
        int openErr = 0;
        int fd = open(path, O_WRONLY | O_TRUNC);
        if (fd >= 0) {
            wrote = lpm_write_all(fd, (const uint8_t *)outData.bytes, outData.length) && (fsync(fd) == 0);
            if (!wrote) openErr = errno;
            close(fd);
        } else {
            openErr = errno;
        }

        (void)vnode_apfs_chown(path, orig.st_uid, orig.st_gid);
        (void)vnode_apfs_chmod(path, orig.st_mode);

        if (!wrote) {
            if (errOut) *errOut = [NSString stringWithFormat:@"覆盖写入失败 errno=%d", openErr];
            return false;
        }
    } else {
        struct stat dirOrig = {0};
        if (lstat(dirPath, &dirOrig) != 0) {
            if (errOut) *errOut = [NSString stringWithFormat:@"lstat 目录失败 errno=%d", errno];
            return false;
        }
        uid_t me = getuid();
        (void)vnode_apfs_chmod(dirPath, (mode_t)(dirOrig.st_mode | 0777));
        (void)vnode_apfs_chown(dirPath, me, dirOrig.st_gid);

        bool wrote = false;
        int openErr = 0;
        int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            wrote = lpm_write_all(fd, (const uint8_t *)outData.bytes, outData.length) && (fsync(fd) == 0);
            if (!wrote) openErr = errno;
            close(fd);
        } else {
            openErr = errno;
        }

        if (wrote) {
            (void)vnode_apfs_chown(path, 0, 0);
            (void)vnode_apfs_chmod(path, 0644);
        }
        (void)vnode_apfs_chown(dirPath, dirOrig.st_uid, dirOrig.st_gid);
        (void)vnode_apfs_chmod(dirPath, dirOrig.st_mode);

        if (!wrote) {
            if (errOut) *errOut = [NSString stringWithFormat:@"创建写入 plist 失败 errno=%d", openErr];
            return false;
        }
    }

    struct stat after = {0};
    if (lstat(path, &after) != 0 || after.st_size != (off_t)outData.length) {
        if (errOut) *errOut = [NSString stringWithFormat:@"写入后校验大小不符 (got=%lld want=%lu)", (long long)after.st_size, (unsigned long)outData.length];
        return false;
    }
    return true;
}

bool lpm_persist_install(NSString **summaryOut) {
    NSString *err = nil;
    NSDictionary *payload = @{ @"devicecontext": @{ @"kLPMStateStateContext": @NO } };
    if (!lpm_write_test_devicecontext_plist(payload, &err)) {
        NSString *msg = [NSString stringWithFormat:@"持久化写入失败：%@", err ?: @"未知错误"];
        lpm_duo_report([@"[LPM-PERSIST] " stringByAppendingString:msg]);
        if (summaryOut) *summaryOut = msg;
        return false;
    }
    uint32_t rc = notify_post(kLPMTestDefaultsNotify);
    NSString *msg = [NSString stringWithFormat:
        @"已持久化写入 %@ (kLPMStateStateContext=NO) 并发送刷新通知 (notify_post rc=%u)。\n"
        @"说明：若 cfprefsd 此前缓存了旧值，可先点③同步内存，或重启手机后自动永久生效；以后每次手动开关省电模式后点②即可 1ms 刷新。",
        kLPMTestDefaultsPlist, rc];
    lpm_duo_report([@"[LPM-PERSIST] " stringByAppendingString:msg]);
    if (summaryOut) *summaryOut = msg;
    return true;
}

bool lpm_persist_remove(NSString **summaryOut) {
    NSString *err = nil;
    if (!lpm_write_test_devicecontext_plist(@{}, &err)) {
        NSString *msg = [NSString stringWithFormat:@"清除持久化配置失败：%@", err ?: @"未知错误"];
        lpm_duo_report([@"[LPM-PERSIST] " stringByAppendingString:msg]);
        if (summaryOut) *summaryOut = msg;
        return false;
    }
    uint32_t rc = notify_post(kLPMTestDefaultsNotify);
    NSString *msg = [NSString stringWithFormat:
        @"已清空 %@ 并发送刷新通知 (notify_post rc=%u)。手动开关一次省电模式或重启即可完全恢复默认。",
        kLPMTestDefaultsPlist, rc];
    lpm_duo_report([@"[LPM-PERSIST] " stringByAppendingString:msg]);
    if (summaryOut) *summaryOut = msg;
    return true;
}

bool lpm_poke_notify(NSString **summaryOut) {
    uint32_t rc = notify_post(kLPMTestDefaultsNotify);
    bool notifyOK = false;
    long lpm = lpm_read_notify_lpm_state(&notifyOK);
    NSString *msg = [NSString stringWithFormat:
        @"已发送 %s 通知 (rc=%u)，当前系统省电开关 = %@（%s）。",
        kLPMTestDefaultsNotify, rc,
        notifyOK ? @(lpm) : @"读取失败",
        notifyOK ? (lpm ? "省电模式开启" : "省电模式关闭") : "error"];
    lpm_duo_report([@"[LPM-POKE] " stringByAppendingString:msg]);
    if (summaryOut) *summaryOut = msg;
    return (rc == NOTIFY_STATUS_OK);
}

static uint64_t lpm_remote_bool_number(int val) {
    uint64_t cls = r_class("NSNumber");
    if (!cls) return 0;
    return r_msg2(cls, "numberWithBool:", (uint64_t)(val ? 1 : 0), 0, 0, 0);
}

static uint64_t lpm_remote_dict_with_obj_key(uint64_t obj, uint64_t key) {
    uint64_t cls = r_class("NSDictionary");
    if (!cls || !obj || !key) return 0;
    return r_msg2(cls, "dictionaryWithObject:forKey:", obj, key, 0, 0);
}

// Shared one-shot 5-layer Duo session runner for powerexperienced.
// mode 1 = 5-layer uncap + persistent cfprefsd sync + DefaultMode lock
// mode 2 = 5-layer restore stock + clear cfprefsd testDefaults
static bool lpm_duo_run_session(int mode, NSString **summaryOut) {
    if (!TerminusDuoRemoteCallSupported()) {
        if (summaryOut) *summaryOut = @"设备/系统不支持 Duo 远程会话。";
        return false;
    }

    bool notifyOK = false;
    long realLPM = lpm_read_notify_lpm_state(&notifyOK);
    lpm_duo_report([NSString stringWithFormat:@"[LPM-DUO] 开始 5 层 powerexperienced Duo 会话，mode=%d，当前系统 notify LPM=%ld",
                    mode, realLPM]);

    NSString *duoError = nil;
    void (^duoLogger)(NSString *) = ^(NSString *line) {
        if (line.length) log_user(@"[PE-DUO] %s\n", line.UTF8String);
    };

    bool started = TerminusDuoGeneralSessionStartForProcessWithLogger(@"powerexperienced",
                                                                        duoLogger, &duoError);
    if (!started) {
        NSString *msg = [NSString stringWithFormat:
            @"连接 powerexperienced Duo 会话失败：%@。注意：每次冷启动 Cyanide 只能开一次 Duo 会话，请彻底划掉 Cyanide 重开后再试。",
            duoError ?: @"未知原因"];
        lpm_duo_report([@"[LPM-DUO] " stringByAppendingString:msg]);
        if (summaryOut) *summaryOut = msg;
        return false;
    }

    int daemonPid = remote_call_current_pid();
    bool precheckOK = false;
    bool okCLPC = false;
    bool okFwd = false;
    bool okBudget = false;
    bool okContext = false;
    bool okModes = false;
    bool okMitig = false;
    long beforeCtxLPM = -1;
    long afterCtxLPM = -1;
    long targetLPM = (mode == 1) ? 0 : (realLPM >= 0 ? (realLPM ? 1 : 0) : 1);

    @try {
        uint64_t clsHelper = r_class("CLPCPolicyInterfaceHelper");
        uint64_t helper = clsHelper ? r_msg2(clsHelper, "sharedInstance", 0, 0, 0, 0) : 0;
        uint64_t clsPTC = r_class("PowerTargetController");
        uint64_t ptc = clsPTC ? r_msg2(clsPTC, "sharedInstance", 0, 0, 0, 0) : 0;
        uint64_t clsDC = r_class("DeviceContext");
        uint64_t dc = clsDC ? r_msg2(clsDC, "sharedInstance", 0, 0, 0, 0) : 0;
        uint64_t clsPMM = r_class("PowerModesManager");
        uint64_t pmm = clsPMM ? r_msg2(clsPMM, "sharedInstance", 0, 0, 0, 0) : 0;
        uint64_t clsPMig = r_class("PowerMitigationsManager");
        uint64_t pmig = clsPMig ? r_msg2(clsPMig, "sharedInstance", 0, 0, 0, 0) : 0;

        lpm_duo_report([NSString stringWithFormat:
            @"[LPM-DUO] pid=%d helper=0x%llx ptc=0x%llx dc=0x%llx pmm=0x%llx pmig=0x%llx",
            daemonPid, (unsigned long long)helper, (unsigned long long)ptc,
            (unsigned long long)dc, (unsigned long long)pmm, (unsigned long long)pmig]);

        if (!r_is_objc_ptr(helper) || !r_is_objc_ptr(ptc)) {
            lpm_duo_report(@"[LPM-DUO] 预检失败：helper 或 ptc 不是有效 ObjC 对象，未做任何修改。");
        } else if (!r_responds(helper, "setLowPowerMode:") ||
                   !r_responds(ptc, "updateLPMBGUtilityPowerTargets:")) {
            lpm_duo_report(@"[LPM-DUO] 预检失败：目标进程不响应核心 selector，未做任何修改。");
        } else {
            precheckOK = true;
            uint64_t keyLPM = r_cfstr("kLPMStateStateContext");
            uint64_t dcObj = r_is_objc_ptr(dc) ? dc : r_msg2(ptc, "deviceContext", 0, 0, 0, 0);

            if (r_is_objc_ptr(dcObj) && keyLPM) {
                uint64_t v = r_msg2(dcObj, "objectForKeyedSubscript:", keyLPM, 0, 0, 0);
                if (r_is_objc_ptr(v)) beforeCtxLPM = (long)r_msg2(v, "boolValue", 0, 0, 0, 0);
            }

            if (mode == 1) {
                // Layer 1: DeviceContext + live cfprefsd testDefaults sync
                if (r_is_objc_ptr(dcObj) && keyLPM) {
                    uint64_t numNo = lpm_remote_bool_number(0);
                    if (r_is_objc_ptr(numNo)) {
                        r_msg2(dcObj, "setObject:forKeyedSubscript:", numNo, keyLPM, 0, 0);
                        okContext = r_last_call_ok();

                        if (r_responds(dcObj, "testDefaults")) {
                            uint64_t td = r_msg2(dcObj, "testDefaults", 0, 0, 0, 0);
                            uint64_t keyDC = r_cfstr("devicecontext");
                            uint64_t overrideDict = lpm_remote_dict_with_obj_key(numNo, keyLPM);
                            if (r_is_objc_ptr(td) && keyDC && r_is_objc_ptr(overrideDict) &&
                                r_responds(td, "setObject:forKey:")) {
                                r_msg2(td, "setObject:forKey:", overrideDict, keyDC, 0, 0);
                                if (r_responds(td, "synchronize")) r_msg2(td, "synchronize", 0, 0, 0, 0);
                                if (r_responds(dcObj, "handleTestDefaultsUpdate")) {
                                    r_msg2(dcObj, "handleTestDefaultsUpdate", 0, 0, 0, 0);
                                }
                            }
                        }
                    }
                }
                usleep(100000);

                // Layer 2: PowerTargetController (clear lastForwardedLPMState cache first!)
                if (r_responds(ptc, "setLastForwardedLPMState:")) {
                    r_msg2(ptc, "setLastForwardedLPMState:", 0, 0, 0, 0);
                }
                if (r_responds(ptc, "forwardLPMStateToCLPC")) {
                    r_msg2(ptc, "forwardLPMStateToCLPC", 0, 0, 0, 0);
                    okFwd = r_last_call_ok();
                }
                r_msg2(ptc, "updateLPMBGUtilityPowerTargets:", 0, 0, 0, 0);
                okBudget = r_last_call_ok();
                if (r_responds(ptc, "removeMitigations")) r_msg2(ptc, "removeMitigations", 0, 0, 0, 0);
                if (r_responds(ptc, "evaluatePowerTargets")) r_msg2(ptc, "evaluatePowerTargets", 0, 0, 0, 0);
                usleep(100000);

                // Layer 3: CLPCPolicyInterfaceHelper direct setLowPowerMode:0
                r_msg2(helper, "setLowPowerMode:", 0, 0, 0, 0);
                okCLPC = r_last_call_ok();
                usleep(100000);

                // Layer 4: PowerModesManager exit ActiveLowPowerMode & lock overridePresent
                if (r_is_objc_ptr(pmm)) {
                    if (r_responds(pmm, "getModeFromName:") && r_responds(pmm, "exitMode:")) {
                        uint64_t modeName = r_cfstr("ActiveLowPowerMode");
                        uint64_t modeObj = modeName ? r_msg2(pmm, "getModeFromName:", modeName, 0, 0, 0) : 0;
                        if (r_is_objc_ptr(modeObj)) {
                            r_msg2(pmm, "exitMode:", modeObj, 0, 0, 0);
                        }
                    }
                    if (r_responds(pmm, "setOverridePresent:")) {
                        uint64_t defMode = r_cfstr("DefaultMode");
                        if (defMode) {
                            r_msg2(pmm, "setOverridePresent:", defMode, 0, 0, 0);
                            okModes = r_last_call_ok();
                        }
                    }
                }
                usleep(50000);

                // Layer 5: PowerMitigationsManager
                if (r_is_objc_ptr(pmig)) {
                    if (r_responds(pmig, "setIsLPMActive:")) {
                        r_msg2(pmig, "setIsLPMActive:", 0, 0, 0, 0);
                        okMitig = r_last_call_ok();
                    }
                    if (r_responds(pmig, "evaluateMitigations")) {
                        r_msg2(pmig, "evaluateMitigations", 0, 0, 0, 0);
                    }
                }
            } else {
                // Restore stock mode
                if (r_is_objc_ptr(dcObj)) {
                    if (r_responds(dcObj, "testDefaults")) {
                        uint64_t td = r_msg2(dcObj, "testDefaults", 0, 0, 0, 0);
                        uint64_t keyDC = r_cfstr("devicecontext");
                        if (r_is_objc_ptr(td) && keyDC && r_responds(td, "removeObjectForKey:")) {
                            r_msg2(td, "removeObjectForKey:", keyDC, 0, 0, 0);
                            if (r_responds(td, "synchronize")) r_msg2(td, "synchronize", 0, 0, 0, 0);
                            if (r_responds(dcObj, "handleTestDefaultsUpdate")) {
                                r_msg2(dcObj, "handleTestDefaultsUpdate", 0, 0, 0, 0);
                            }
                        }
                    }
                    if (r_responds(dcObj, "handleLPMStateChange")) {
                        r_msg2(dcObj, "handleLPMStateChange", 0, 0, 0, 0);
                        okContext = r_last_call_ok();
                    }
                }
                usleep(100000);

                if (r_is_objc_ptr(pmm)) {
                    if (r_responds(pmm, "setOverridePresent:")) {
                        r_msg2(pmm, "setOverridePresent:", 0, 0, 0, 0);
                        okModes = r_last_call_ok();
                    }
                    if (r_responds(pmm, "evaluatePowerModes")) {
                        r_msg2(pmm, "evaluatePowerModes", 0, 0, 0, 0);
                    }
                }

                if (r_responds(ptc, "setLastForwardedLPMState:")) {
                    r_msg2(ptc, "setLastForwardedLPMState:", 0, 0, 0, 0);
                }
                if (r_responds(ptc, "forwardLPMStateToCLPC")) {
                    r_msg2(ptc, "forwardLPMStateToCLPC", 0, 0, 0, 0);
                    okFwd = r_last_call_ok();
                }
                r_msg2(ptc, "updateLPMBGUtilityPowerTargets:", (uint64_t)targetLPM, 0, 0, 0);
                okBudget = r_last_call_ok();
                if (r_responds(ptc, "evaluatePowerTargets")) r_msg2(ptc, "evaluatePowerTargets", 0, 0, 0, 0);

                r_msg2(helper, "setLowPowerMode:", (uint64_t)targetLPM, 0, 0, 0);
                okCLPC = r_last_call_ok();

                if (r_is_objc_ptr(pmig)) {
                    if (r_responds(pmig, "setIsLPMActive:")) {
                        r_msg2(pmig, "setIsLPMActive:", (uint64_t)targetLPM, 0, 0, 0);
                        okMitig = r_last_call_ok();
                    }
                    if (r_responds(pmig, "evaluateMitigations")) {
                        r_msg2(pmig, "evaluateMitigations", 0, 0, 0, 0);
                    }
                }
            }

            if (r_is_objc_ptr(dcObj) && keyLPM) {
                uint64_t v2 = r_msg2(dcObj, "objectForKeyedSubscript:", keyLPM, 0, 0, 0);
                if (r_is_objc_ptr(v2)) afterCtxLPM = (long)r_msg2(v2, "boolValue", 0, 0, 0, 0);
            }
            lpm_duo_report([NSString stringWithFormat:
                @"[LPM-DUO] 结果 targetLPM=%ld ctx(%ld->%ld ok=%d) fwd=%d budget=%d clpc=%d modes=%d mitig=%d",
                targetLPM, beforeCtxLPM, afterCtxLPM, okContext, okFwd, okBudget, okCLPC, okModes, okMitig]);
        }
    } @finally {
        // Always hand the hijacked main thread back to powerexperienced promptly.
        TerminusDuoGeneralSessionStop();
    }

    if (!precheckOK) {
        if (summaryOut) *summaryOut = @"预检未通过（对象或 selector 不匹配），已在未下发 LPM 修改的情况下断开会话。";
        return false;
    }

    usleep(500000);
    int alive = (daemonPid > 0) ? kill(daemonPid, 0) : -1;
    bool running = alive == 0 || errno == EPERM;
    lpm_duo_report([NSString stringWithFormat:
        @"[LPM-DUO] 会话已断开；powerexperienced(pid %d) %s。",
        daemonPid, running ? @"存活" : @"不在运行(可能重启或异常)"]);

    bool ok = okCLPC && okBudget && running;
    if (summaryOut) {
        if (!running) {
            *summaryOut = @"操作后 powerexperienced 进程未存活，请重启手机恢复正常状态。";
        } else if (ok) {
            *summaryOut = (mode == 1)
                ? [NSString stringWithFormat:@"5 层 LPM 满频与持久化覆盖已完成 (ctx %ld->%ld, clpc=%d, budget=%d, modes=%d, mitig=%d)，powerexperienced 存活。",
                   beforeCtxLPM, afterCtxLPM, okCLPC, okBudget, okModes, okMitig]
                : [NSString stringWithFormat:@"已恢复系统默认 LPM 状态并清除持久化 (ctx %ld->%ld, clpc=%d, budget=%d, modes=%d)，powerexperienced 存活。",
                   beforeCtxLPM, afterCtxLPM, okCLPC, okBudget, okModes];
        } else {
            *summaryOut = [NSString stringWithFormat:
                @"部分远程调用回执异常 (clpc=%d, budget=%d, ctx=%d, modes=%d)。",
                okCLPC, okBudget, okContext, okModes];
        }
    }
    return ok;
}

bool lpm_duo_uncap(NSString **summaryOut) {
    return lpm_duo_run_session(1, summaryOut);
}

bool lpm_duo_restore(NSString **summaryOut) {
    return lpm_duo_run_session(2, summaryOut);
}

static uint64_t lpm_bench_kernel(uint32_t iters) {
    volatile uint64_t x = 0x123456789abcdef0ULL;
    uint64_t a = 0x9e3779b97f4a7c15ULL;
    uint64_t b = 0xbf58476d1ce4e5b9ULL;
    for (uint32_t i = 0; i < iters; i++) {
        a = (a ^ b) * 0x94d049bb133111ebULL;
        b = (b + a) ^ (a >> 27);
        x ^= (a + b);
    }
    return x;
}

static double lpm_ns_from_mach(uint64_t dt) {
    static mach_timebase_info_data_t tb = {0, 0};
    if (tb.denom == 0) mach_timebase_info(&tb);
    return (double)dt * (double)tb.numer / (double)tb.denom;
}

bool lpm_duo_local_status(NSString **summaryOut) {
    bool notifyOK = false;
    long lpm = lpm_read_notify_lpm_state(&notifyOK);
    BOOL piLPM = NSProcessInfo.processInfo.isLowPowerModeEnabled;
    long thermal = (long)NSProcessInfo.processInfo.thermalState;
    static const char *tNames[] = { "nominal", "fair", "serious", "critical" };
    const char *tStr = (thermal >= 0 && thermal < 4) ? tNames[thermal] : "?";

    const uint32_t iters = 40000000U;
    uint64_t t0 = mach_absolute_time();
    (void)lpm_bench_kernel(iters);
    uint64_t t1 = mach_absolute_time();
    double ms1 = lpm_ns_from_mach(t1 - t0) / 1e6;
    double mops1 = (ms1 > 0.0) ? ((double)iters / 1e6) / (ms1 / 1e3) : 0.0;

    dispatch_group_t grp = dispatch_group_create();
    dispatch_queue_t q = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
    uint64_t t2 = mach_absolute_time();
    for (int i = 0; i < 2; i++) {
        dispatch_group_async(grp, q, ^{
            (void)lpm_bench_kernel(iters);
        });
    }
    dispatch_group_wait(grp, DISPATCH_TIME_FOREVER);
    uint64_t t3 = mach_absolute_time();
    double ms2 = lpm_ns_from_mach(t3 - t2) / 1e6;
    double mops2 = (ms2 > 0.0) ? ((double)(iters * 2ULL) / 1e6) / (ms2 / 1e3) : 0.0;

    NSString *msg = [NSString stringWithFormat:
        @"notify LPM: %@ (%s)\n"
        @"ProcessInfo LPM: %@\n"
        @"系统热状态: %s\n"
        @"CPU 算力快测 (40M×1 / 40M×2):\n"
        @"• 单核: %.1f Mops/s (%.1f ms)\n"
        @"• 双核: %.1f Mops/s (%.1f ms)\n\n"
        @"对比方式：先在“未解锁低电量模式”测一次记下 Mops/s，再点 ①+② 或 ③ 解锁后测一次即可直观看到频率提升。",
        notifyOK ? @(lpm) : @"读取失败",
        notifyOK ? (lpm ? "省电模式已开启" : "省电模式关闭") : "error",
        piLPM ? @"YES" : @"NO",
        tStr, mops1, ms1, mops2, ms2];
    lpm_duo_report([@"[LPM-STATUS]\n" stringByAppendingString:msg]);
    if (summaryOut) *summaryOut = msg;
    return true;
}
