//
//  powercuff.h
//  Native port of rpetrich's Powercuff via the Cyanide remote-call bridge.
//

#ifndef powercuff_h
#define powercuff_h

#import <stdbool.h>

bool powercuff_apply(const char *level);

@class NSString;
// Beta 7 Duo general-session LPM & persistent testDefaults unlock targeting powerexperienced.
bool lpm_persist_install(NSString **summaryOut); // Tier 1: write root test.devicecontext plist + notify_post
bool lpm_persist_remove(NSString **summaryOut);  // Tier 1: clear root test.devicecontext plist + notify_post
bool lpm_poke_notify(NSString **summaryOut);     // Zero-KRW: notify_post testdevicecontext.changed
bool lpm_duo_uncap(NSString **summaryOut);       // Tier 2: 5-layer Duo uncap + live cfprefsd sync
bool lpm_duo_restore(NSString **summaryOut);     // Tier 2: 5-layer Duo restore + clear cfprefsd
bool lpm_duo_local_status(NSString **summaryOut); // Local status + CPU micro-benchmark (no Duo/KRW)

#endif
