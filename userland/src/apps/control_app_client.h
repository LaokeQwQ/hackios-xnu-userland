/*
 * control_app_client.h - Objective-C IPC client for annibale-settingsd and
 * read-only live kernel telemetry queries for AnnibaleControl.app.
 */
#ifndef ANNIBALE_CONTROL_APP_CLIENT_H
#define ANNIBALE_CONTROL_APP_CLIENT_H

#import <UIKit/UIKit.h>

#import "control_app_l10n.h"
#include "annibale_settings_core.h"
#include "annibale_usbc_parse.h"

NS_ASSUME_NONNULL_BEGIN

@interface AnnibaleTelemetry : NSObject
@property (nonatomic, assign) BOOL batteryPresent;
@property (nonatomic, assign) int32_t socPct;
@property (nonatomic, assign) int32_t voltageMv;
@property (nonatomic, assign) int32_t currentMa;
@property (nonatomic, assign) int32_t tempC;
@property (nonatomic, assign) BOOL chargerPresent;
@property (nonatomic, assign) BOOL charging;
@property (nonatomic, assign) int32_t chargerAction;
@property (nonatomic, assign) int32_t cycles;
@property (nonatomic, assign) int32_t gaugeSohPct;
@property (nonatomic, assign) BOOL currentValid;
@property (nonatomic, assign) BOOL batteryOnlyValid;
@property (nonatomic, assign) BOOL batteryOnly;
@property (nonatomic, assign) int32_t fbOverlay;
@property (nonatomic, assign) int32_t fbStill;
@property (nonatomic, copy) NSString *chargerStateText;
@property (nonatomic, copy) NSString *backlightCapText;
@property (nonatomic, copy) NSString *activeBootargs;
@property (nonatomic, copy) NSString *usbcStateText;
@property (nonatomic, assign) struct ann_usbc_state usbcState;

- (double)netPowerWatts;
- (NSString *)batteryGaugeText;
- (NSString *)powerBadgeText;
@end

@interface AnnibaleDiagExportResult : NSObject
@property (nonatomic, assign) BOOL ok;
@property (nonatomic, copy) NSString *path;
@property (nonatomic, assign) NSUInteger bytes;
@property (nonatomic, assign) uint32_t redactedTotal;
@property (nonatomic, assign) uint32_t redactedMac;
@property (nonatomic, assign) uint32_t redactedIp;
@property (nonatomic, assign) uint32_t redactedSecret;
@property (nonatomic, assign) uint32_t redactedPath;
@property (nonatomic, assign) uint32_t redactedTelecom;
@property (nonatomic, assign) BOOL truncated;
@property (nonatomic, copy, nullable) NSString *content;
@property (nonatomic, copy, nullable) NSString *errorMessage;
@end

@interface AnnibaleSafeModeState : NSObject
@property (nonatomic, assign) BOOL active;
@property (nonatomic, assign) BOOL bootSafeMode;
@property (nonatomic, assign) BOOL bootSafeGfx;
@property (nonatomic, assign) BOOL crashSafeMode;
@property (nonatomic, assign) uint32_t crashCount;
@property (nonatomic, copy) NSString *culprit;
@property (nonatomic, copy) NSString *candidates;
@end

typedef NS_ENUM(NSInteger, AnnibaleJBDirectory) {
	AnnibaleJBDirectoryNone = 0,
	AnnibaleJBDirectoryEmpty = 1,
	AnnibaleJBDirectoryArchivable = 2,
	AnnibaleJBDirectoryArchived = 3,
};

@interface AnnibaleJBState : NSObject
@property (nonatomic) NSInteger layout;
@property (nonatomic) BOOL irisinInstaller;
@property (nonatomic, readonly) BOOL usesIrisin;
@property (nonatomic, readonly) BOOL active;
@property (nonatomic, assign) BOOL jbEnabled;
@property (nonatomic, assign) BOOL jbPresent;
@property (nonatomic, assign) BOOL jbLinked;
@property (nonatomic, assign) BOOL prefixInUse;
@property (nonatomic, assign) AnnibaleJBDirectory directory;
@property (nonatomic, assign) BOOL installerAvailable;
@property (nonatomic, assign) BOOL injectorInstalled;
@property (nonatomic, assign) BOOL tweaksEnabled;
@property (nonatomic, assign) BOOL tweaksEffective;
@property (nonatomic, assign) uint32_t tweakCount;
@end

@interface AnnibaleDeviceInfo : NSObject
@property (nonatomic, copy) NSString *model;
@property (nonatomic, copy) NSString *osVersion;
@property (nonatomic, copy) NSString *kernelVersion;
@property (nonatomic, copy) NSString *serialMasked;
@property (nonatomic, copy) NSString *serialRaw;
@end

@interface AnnibaleCrashEntry : NSObject
@property (nonatomic, copy) NSString *source; /* @"m" or @"r" */
@property (nonatomic, copy) NSString *name;
@property (nonatomic, assign) uint64_t sizeBytes;
@property (nonatomic, assign) int64_t mtime;
@end

@interface AnnibaleJBDaemonEntry : NSObject
@property (nonatomic, copy) NSString *label;
@property (nonatomic, copy) NSString *program;
@property (nonatomic, assign) BOOL enabled;
@property (nonatomic, assign) BOOL running;
@property (nonatomic, assign) int32_t pid;
@end

typedef void (^AnnibaleActionCompletion)(BOOL ok, BOOL appliedNow, BOOL needsReboot, NSString * _Nullable message);
typedef void (^AnnibaleDiagCompletion)(AnnibaleDiagExportResult *result);
typedef void (^AnnibaleDeviceInfoCompletion)(AnnibaleDeviceInfo * _Nullable info, NSString * _Nullable errorMessage);
typedef void (^AnnibaleCrashListCompletion)(NSArray<AnnibaleCrashEntry *> *entries, NSString * _Nullable errorMessage);
typedef void (^AnnibaleCrashReadCompletion)(BOOL ok, uint32_t redactedCount, NSString * _Nullable content, NSString * _Nullable errorMessage);
typedef void (^AnnibaleJBDaemonListCompletion)(NSArray<AnnibaleJBDaemonEntry *> *entries, NSString * _Nullable errorMessage);

@interface AnnibaleSettingsClient : NSObject

@property (nonatomic, readonly) BOOL daemonConnected;
@property (nonatomic, readonly, copy) NSString *stagedBootargs;
@property (nonatomic, readonly, copy, nullable) NSString *lastError;
@property (nonatomic, readonly, strong) AnnibaleSafeModeState *safeModeState;
@property (nonatomic, readonly, strong) AnnibaleJBState *jbState;

+ (instancetype)sharedClient;

- (struct ann_settings_state)currentState;
- (BOOL)supportsSettingID:(enum ann_setting_id)settingID;
- (int32_t)valueForID:(enum ann_setting_id)settingID;
- (struct ann_island_rect)currentIsland;
- (struct ann_fod_config)currentFOD;
- (BOOL)hasPendingRebootBootargs:(NSString *)activeBootargs;

- (AnnibaleTelemetry *)readLiveTelemetry;

- (void)refreshAllWithCompletion:(nullable void (^)(BOOL connected))completion;
- (void)refreshExtendedStateWithCompletion:(nullable void (^)(BOOL ok))completion;
- (void)setSettingID:(enum ann_setting_id)settingID
               value:(int32_t)value
          completion:(nullable AnnibaleActionCompletion)completion;
- (void)setIsland:(struct ann_island_rect)rect
       completion:(nullable AnnibaleActionCompletion)completion;
- (void)setFOD:(struct ann_fod_config)cfg
    completion:(nullable AnnibaleActionCompletion)completion;
- (void)resetGroup:(enum ann_setting_group)group
        completion:(nullable AnnibaleActionCompletion)completion;
- (void)resetAllWithCompletion:(nullable AnnibaleActionCompletion)completion;
- (void)exportDiagnosticWithCompletion:(nullable AnnibaleDiagCompletion)completion;

/* Post-v0.3.6 P1B+P2 Safe Mode, Rootless /var/jb, Device Info & Crash Preview. */
- (void)setSafeModeLevel:(int)level completion:(nullable AnnibaleActionCompletion)completion;
- (void)clearSafeModeWithCompletion:(nullable AnnibaleActionCompletion)completion;
- (void)setJBEnabled:(BOOL)enabled completion:(nullable AnnibaleActionCompletion)completion;
- (void)installIrisinRootless:(BOOL)rootless completion:(AnnibaleActionCompletion)completion;
- (void)installOwnGoalWithCompletion:(AnnibaleActionCompletion)completion;
- (void)installJBWithCompletion:(nullable AnnibaleActionCompletion)completion;
- (void)setTweaksEnabled:(BOOL)enabled completion:(nullable AnnibaleActionCompletion)completion;
- (void)wipeJBWithCompletion:(nullable AnnibaleActionCompletion)completion;
- (void)archiveJBDirectoryWithCompletion:(nullable AnnibaleActionCompletion)completion;
- (void)restoreJBDirectoryWithCompletion:(nullable AnnibaleActionCompletion)completion;
- (void)fetchJBDaemonsWithCompletion:(nullable AnnibaleJBDaemonListCompletion)completion;
- (void)setJBDaemonLabel:(NSString *)label
                 enabled:(BOOL)enabled
              completion:(nullable AnnibaleActionCompletion)completion;
- (void)respringWithCompletion:(nullable AnnibaleActionCompletion)completion;
- (void)fetchDeviceInfoWithCompletion:(nullable AnnibaleDeviceInfoCompletion)completion;
- (void)fetchCrashListWithCompletion:(nullable AnnibaleCrashListCompletion)completion;
- (void)fetchCrashPreviewForSource:(NSString *)source
                              name:(NSString *)name
                        completion:(nullable AnnibaleCrashReadCompletion)completion;

@end

/* View controllers implemented in control_app_{fod,island,diag,system,jb,usb}_vc.m. */
@interface AnnibaleFODViewController : UITableViewController
@end

@interface AnnibaleIslandViewController : UITableViewController
@end

@interface AnnibaleDiagViewController : UIViewController
@end

@interface AnnibaleCrashListViewController : UITableViewController
@end

@interface AnnibaleDeviceInfoViewController : UITableViewController
@end

@interface AnnibaleRootlessViewController : UITableViewController
@end

@interface AnnibaleUsbViewController : UITableViewController
@end

@interface AnnibaleIpaPreflightViewController : UITableViewController
@end

extern NSString *AnnibaleUsbEnableWarningMessage(void);

NS_ASSUME_NONNULL_END

#endif /* ANNIBALE_CONTROL_APP_CLIENT_H */
