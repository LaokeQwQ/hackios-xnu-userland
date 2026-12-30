#!/usr/bin/env python3
"""Run the Mesa catalog code with Foundation, a local directory and a mock driver."""

from pathlib import Path
import subprocess
import tempfile

SERVICES = Path(__file__).resolve().parents[2] / 'userland/src/services'
HARNESS = r'''
#import <Foundation/Foundation.h>
#include <sys/ioctl.h>
#include <assert.h>
#include <notify.h>
#include <stdatomic.h>
#include <os/log.h>
#include "annibale_fp.h"

static int listError, accessoryError, saveError, deleteError, loadError;
static unsigned delayedReads, listCalls, beginAttempts, waitAttempts, stepAttempts;
static int delayedError, beginError;
static bool touchBeforeError;
static unsigned fingerOn, fingerOff, failures, cancels;
static dispatch_semaphore_t completed;
static _Atomic uint32_t lastHUD;
static uint32_t testHUD(int token, uint64_t value) {
    assert(token == 1);
    atomic_store(&lastHUD, (uint32_t)value);
    return NOTIFY_STATUS_OK;
}
/* Keep the native test isolated from device/host notifications. */
#define notify_register_check(name, token) (*(token) = 1, NOTIFY_STATUS_OK)
#define notify_set_state(token, value) testHUD(token, value)
#define notify_post(name) NOTIFY_STATUS_OK
static unsigned deleteCalls, syncCalls, persistSaves;
static bool readerReady, templatesAtBoot, dropOnSave;
static unsigned notifications, writes;
static NSMutableArray *catalog;
static NSArray *archived;
static NSRecursiveLock *catalogLock;
static uint32_t userState;
static NSMutableArray *active;
static dispatch_queue_t commands;
static struct annibale_fp_list bootList;

static int listIoctl(int fd, unsigned long command, ...) {
    if (command == ANNIBALE_FP_IOC_CANCEL) { cancels++; return 0; }
    if (command == ANNIBALE_FP_IOC_ENROLL_BEGIN) {
        beginAttempts++;
        if (beginError) { errno = beginError; return -1; }
        return 0;
    }
    if (command == ANNIBALE_FP_IOC_GET_STATUS) {
        va_list ap;
        va_start(ap, command);
        *va_arg(ap, struct annibale_fp_status *) = (struct annibale_fp_status){ .panel_on = 1 };
        va_end(ap);
        return 0;
    }
    if (command == ANNIBALE_FP_IOC_WAIT_FINGER) {
        waitAttempts++;
        assert(waitAttempts <= 3);
        if (touchBeforeError) return 0;
        errno = waitAttempts == 1 ? EINTR : waitAttempts == 2 ? ETIMEDOUT : ECANCELED;
        return -1;
    }
    if (command == ANNIBALE_FP_IOC_ENROLL_STEP) {
        assert(touchBeforeError);
        stepAttempts++;
        errno = EIO;
        return -1;
    }
    if (command == ANNIBALE_FP_IOC_DELETE) {
        va_list ap;
        va_start(ap, command);
        struct annibale_fp_delete_req *r = va_arg(ap, struct annibale_fp_delete_req *);
        va_end(ap);
        deleteCalls++;
        assert(r->mode == ANNIBALE_FP_DELETE_BY_UUID && r->uid == 501);
        assert(bootList.count == 2 && !memcmp(r->uuid, bootList.items[1].uuid, 16));
        if (deleteError) { errno = deleteError; return -1; }
        bootList.count--;
        return 0;
    }
    assert(command == ANNIBALE_FP_IOC_LIST);
    listCalls++;
    if (delayedReads != 0) {
        delayedReads--;
        errno = delayedError;
        return -1;
    }
    if (listError) { errno = listError; return -1; }
    va_list ap;
    va_start(ap, command);
    *va_arg(ap, struct annibale_fp_list *) = bootList;
    va_end(ap);
    return 0;
}
#define ioctl listIoctl
#include "bkdm1_mesa.m"
#undef ioctl
#undef notify_register_check
#undef notify_set_state
#undef notify_post

os_log_t __osLog, __osLogTrace;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wincomplete-implementation"
#pragma clang diagnostic ignored "-Wprotocol"
@implementation BiometricKitIdentity
+ (BOOL)supportsSecureCoding { return NO; }
+ (instancetype)biometricKitIdentity { return [self new]; }
@end
@implementation UserProtectedConfig @end
@implementation SystemProtectedConfig @end
@implementation BiometricOperation
- (uint32_t)cancelledMessage { return 0; }
@end
@implementation BiometricMatchOperation @end
@implementation BiometricEnrollOperation @end
@implementation BiometricKitXPCExportedClientObject
- (void)enrollResult:(BiometricKitIdentity *)identity details:(NSDictionary *)details {
    assert(!identity && !details);
    failures++;
    dispatch_semaphore_signal(completed);
}
@end
@implementation BKCatacomb
- (NSString *)catacombDir { return @"catalog"; }
@end
@implementation CatacombComponent
+ (instancetype)componentForUserID:(uint32_t)uid {
    CatacombComponent *c = [self new];
    c->_userID = uid;
    return c;
}
+ (instancetype)masterComponent { return [self componentForUserID:UINT32_MAX]; }
- (BOOL)isEqual:(id)obj { return [obj isKindOfClass:[CatacombComponent class]] && [obj userID] == self.userID; }
- (NSUInteger)hash { return self.userID; }
@end
@implementation BiometricKitXPCServer
- (dispatch_queue_t)cmdDispatchQueue { return commands; }
- (NSArray *)activeBioOpsQueue { return active; }
- (void)sendStatusMessage:(uint32_t)msg toClient:(BiometricKitXPCExportedClientObject *)client {
    assert(client != nil);
    if (msg == kBKStatusFingerOn) { fingerOn++; return; }
    assert(msg == kBKStatusFingerOff);
    fingerOff++;
}
- (void)switchToNextBioOperation:(BOOL)resume {
    assert(resume && active.count);
    [active removeObjectAtIndex:0];
}
- (int)initMatchOperation:(BiometricMatchOperation *)op filter:(NSDictionary *)filter
                  options:(NSDictionary *)options client:(id)client {
    op.stopOnSuccess = YES;
    op.noBioLockout = NO;
    return 0;
}
- (BKCatacomb *)catacomb { return [BKCatacomb new]; }
- (NSRecursiveLock *)catacombLock { return catalogLock; }
- (int)readCatacombState {
    NSMutableData *buf = [NSMutableData data];
    int rc = [(BiometricKitXPCServerMesa *)self performGetCatacombStateCommand:buf];
    if (rc) return rc;
    userState = 0;
    const struct bkdm1_catacomb_state *items = buf.bytes;
    for (size_t i = 0; i < buf.length / sizeof(*items); i++)
        if (items[i].uid == 501) userState = items[i].state;
    return 0;
}
- (int)loadCatacombForUser:(uint32_t)uid {
    assert(uid == 501);
    if (loadError) {
        assert([(BiometricKitXPCServerMesa *)self performRemoveUserDataCommand:uid] != 0);
        return loadError;
    }
    [catalog setArray:archived];
    return 0;
}
- (int)syncTemplateListForUser:(uint32_t)uid {
    syncCalls++;
    return 0;
}
- (int)checkCatacombForUser:(uint32_t)uid {
    if ((userState & 3) != 1) return 0;
    int rc = [self loadCatacombForUser:uid];
    if (!rc) [self syncTemplateListForUser:uid];
    return rc;
}
- (NSString *)catacombFileNameForComponent:(CatacombComponent *)c {
    return c.userID == UINT32_MAX ? @"master.cat" : [NSString stringWithFormat:@"user_%08x.cat", c.userID];
}
- (int)cacheAccessories { readerReady = !accessoryError; return accessoryError; }
- (void)addIdentityObject:(id)ident { [catalog addObject:ident]; }
- (void)clearTemplateList { [catalog removeAllObjects]; }
- (void)clearTemplateListForUser:(uint32_t)uid {
    for (BiometricKitIdentity *entry in [catalog copy])
        if (entry.userID == uid) [catalog removeObjectIdenticalTo:entry];
}
- (NSArray *)identitiesOfUser:(uint32_t)uid {
    NSMutableArray *out = [NSMutableArray array];
    for (BiometricKitIdentity *entry in catalog)
        if (entry.userID == uid) [out addObject:entry];
    return out;
}
- (void)removeIdentityObject:(id)ident { [catalog removeObjectIdenticalTo:ident]; }
- (uint64_t)identitiesCount { return catalog.count; }
- (id)getIdentityObjectByUserID:(uint32_t)uid UUID:(NSUUID *)uuid {
    for (BiometricKitIdentity *obj in catalog)
        if (obj.userID == uid && [obj.uuid isEqual:uuid]) return obj;
    return nil;
}
- (void)setTemplatesAtBoot:(BOOL)value { templatesAtBoot = value; }
- (int)updatePropertiesOfIdentities { return readerReady ? 0 : 0x105; }
- (void)updateEnrollmentChangedNotification:(BOOL)enrolled { assert(enrolled); notifications++; }
- (int)saveCatacombForIdentity:(BiometricKitIdentity *)ident {
    assert([catalog containsObject:ident]);
    if (dropOnSave) [catalog removeObjectIdenticalTo:ident];
    return [self saveCatacombForComponents:@[[CatacombComponent componentForUserID:ident.userID]]];
}
- (int)saveCatacombForComponents:(NSArray *)components {
    if (!components) {
        assert([self readCatacombState] == 0);
        if (!(userState & 4)) return 0;
    }
    writes++;
    if (saveError) return saveError;
    archived = [catalog copy];
    assert([@"master" writeToFile:@"catalog/master.cat" atomically:YES encoding:NSUTF8StringEncoding error:NULL]);
    assert([@"user" writeToFile:@"catalog/user_000001f5.cat" atomically:YES encoding:NSUTF8StringEncoding error:NULL]);
    return 0;
}
@end
#pragma clang diagnostic pop

@interface TestMesa : BiometricKitXPCServerMesa @end
@implementation TestMesa
- (void)loadPersistedConfig { _catacombUUID = [NSUUID UUID]; _hasPersistedCatacombUUID = NO; }
- (void)savePersistedConfig {
    persistSaves++;
    if (_catacombUUID != nil) {
        [_catacombUUID getUUIDBytes:_persistedCatacombUUID];
        _hasPersistedCatacombUUID = YES;
    }
}
- (void)registerKeybagNotifications {}
@end

static void runEnrollmentReadiness(void) {
    commands = dispatch_queue_create("bkdm1-enroll-test", DISPATCH_QUEUE_SERIAL);
    completed = dispatch_semaphore_create(0);
    __osLog = OS_LOG_DISABLED;
    active = [NSMutableArray array];
    /* A brief interruption resolves in the read-only preflight itself. */
    delayedError = EINTR;
    delayedReads = 2;
    unsigned before = listCalls;
    TestMesa *fast = [[TestMesa alloc] initWithDeviceFD:-1];
    assert(fast && listCalls == before + 3 && !delayedReads);
    assert([fast verifyMesaCatalog] == 0);

    /* Persistent contention stays blocked until a clean follow-up query. */
    delayedError = EBUSY;
    delayedReads = 6;
    before = listCalls;
    TestMesa *slow = [[TestMesa alloc] initWithDeviceFD:-1];
    assert(slow && listCalls == before + 3 && !templatesAtBoot);
    uint32_t state = UINT32_MAX;
    assert([slow performGetDeviceHardwareStateCommand:&state] == EBUSY && state == UINT32_MAX);
    assert(!delayedReads && listCalls == before + 6);
    assert([slow performGetDeviceHardwareStateCommand:&state] == 0);
    assert([slow verifyMesaCatalog] == 0 && !templatesAtBoot);

    /* A new index or archive is not an empty first boot; hard errors stay latched. */
    delayedError = EAGAIN;
    delayedReads = 3;
    TestMesa *changed = [[TestMesa alloc] initWithDeviceFD:-1];
    bootList.count = 1;
    assert([changed performGetDeviceHardwareStateCommand:NULL] == ESTALE);
    bootList.count = 0;
    assert([changed performGetDeviceHardwareStateCommand:NULL] == ESTALE);
    delayedReads = 3;
    TestMesa *newFile = [[TestMesa alloc] initWithDeviceFD:-1];
    assert([@"master" writeToFile:@"catalog/master.cat" atomically:YES encoding:NSUTF8StringEncoding error:NULL]);
    before = listCalls;
    assert([newFile performGetDeviceHardwareStateCommand:NULL] == ESTALE && listCalls == before);
    assert(unlink("catalog/master.cat") == 0);
    assert([newFile performGetDeviceHardwareStateCommand:NULL] == ESTALE && listCalls == before);
    listError = EACCES;
    before = listCalls;
    TestMesa *denied = [[TestMesa alloc] initWithDeviceFD:-1];
    listError = 0;
    assert([denied performGetDeviceHardwareStateCommand:NULL] == EACCES && listCalls == before + 1);

    /* BEGIN must not be replayed. A failed replacement retires only the old worker. */
    delayedReads = 3;
    TestMesa *server = [[TestMesa alloc] initWithDeviceFD:-1];
    BiometricEnrollOperation *first = [BiometricEnrollOperation new];
    first.userID = 501;
    first.client = [BiometricKitXPCExportedClientObject new];
    BiometricOperation *previous = [BiometricOperation new];
    dispatch_sync(commands, ^{
        [active addObject:previous];
        [server activateDeviceOperation:previous];
        [active addObject:first];
        beginError = EBUSY;
        assert([server performEnrollCommand:first] == EBUSY);
        assert(beginAttempts == 1 && !failures && !waitAttempts);
        assert(active.count == 1 && active.firstObject == first && !atomic_load(&lastHUD));
        [active removeObjectAtIndex:0];  /* Synchronous rejection is consumed by the caller. */
        beginError = 0;
    });

    /* A down-wait can be cancelled by the display without a client cancel.
     * A fatal step after contact also has to balance exactly one FingerOn. */
    for (int step = 0; step < 2; step++) {
        touchBeforeError = step != 0;
        waitAttempts = stepAttempts = fingerOn = fingerOff = cancels = 0;
        dispatch_sync(commands, ^{
            BiometricEnrollOperation *op = [BiometricEnrollOperation new];
            op.userID = 501;
            op.client = [BiometricKitXPCExportedClientObject new];
            [active addObject:op];
            assert([server performEnrollCommand:op] == 0);
        });
        assert(dispatch_semaphore_wait(completed, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC)) == 0);
        dispatch_sync(commands, ^{
            assert(!active.count && !atomic_load(&lastHUD));
            assert(failures == (unsigned)step + 1 && cancels == 2);
            assert(waitAttempts == (step ? 1u : 3u) && stepAttempts == (unsigned)step);
            assert(fingerOn == (unsigned)step && fingerOff == (unsigned)step);
        });
    }
    assert(!writes && !deleteCalls && !persistSaves && !catalog.count && !notifications);
    /* Unlocked restart with a stale archive and confirmed empty driver index
     * must clear the stale names instead of latching ESTALE across enroll. */
    bootList.count = 0;
    readerReady = true;
    BiometricKitIdentity *staleId = [BiometricKitIdentity new];
    staleId.userID = 501;
    staleId.uuid = [NSUUID UUID];
    archived = @[staleId];
    [catalog removeAllObjects];
    TestMesa *staleBoot = [[TestMesa alloc] initWithDeviceFD:-1];
    assert(staleBoot && [staleBoot prepareMesaCatalog] == 0 && !templatesAtBoot && !catalog.count);
    assert([staleBoot performGetDeviceHardwareStateCommand:NULL] == 0);
    readerReady = false;

    puts("bkdm1: transient startup, interrupted preflight, failed replacement and retries passed");
}

int main(void) { @autoreleasepool {
    catalogLock = [NSRecursiveLock new];
    catalog = [NSMutableArray array];
    BiometricKitXPCServerMesa *server = [BiometricKitXPCServerMesa new];
    BiometricKitIdentity *identity = [BiometricKitIdentity new];
    identity.userID = 501;
    identity.uuid = [NSUUID UUID];
    NSMutableData *buf = [NSMutableData data];
    assert([server performGetCatacombStateCommand:buf] == 0 && buf.length == 0);
    assert(mkdir("catalog", 0700) == 0);
    runEnrollmentReadiness();
    assert([@"old" writeToFile:@"catalog/other_501.cat" atomically:YES encoding:NSUTF8StringEncoding error:NULL]);
    assert([server performGetCatacombStateCommand:buf] == 0 && buf.length == 0);
    accessoryError = EIO;
    assert([server prepareMesaCatalog] == EIO);
    bootList.count = 1;
    bootList.items[0].uid = 501;
    bootList.items[0].slot_id = 1;
    [identity.uuid getUUIDBytes:bootList.items[0].uuid];
    assert([server publishEnrolledIdentity:identity] == 0x105 && !catalog.count && !writes);
    accessoryError = 0;
    listError = EIO;
    assert([server prepareMesaCatalog] == EIO);
    listError = 0;
    assert([server prepareMesaCatalog] == ESTALE && !catalog.count && !deleteCalls);
    bootList.count = 0;
    assert([server prepareMesaCatalog] == 0 && !templatesAtBoot);
    bootList.count = 1;
    saveError = EIO;
    assert([server publishEnrolledIdentity:identity] == EIO && !catalog.count && !notifications);
    saveError = 0;
    assert([server publishEnrolledIdentity:identity] == 0 && catalog.count == 1 && notifications == 1);
    assert([server performGetCatacombStateCommand:buf] == 0);
    assert(buf.length == 2 * sizeof(struct bkdm1_catacomb_state));
    const struct bkdm1_catacomb_state *states = buf.bytes;
    assert(states[0].uid == UINT32_MAX && states[0].state == 1);
    assert(states[1].uid == 501 && states[1].state == 3);
    NSDictionary *filter = @{@"BKFilterIdentity": identity};
    NSDictionary *extend = @{@"BKOptionMatchForExtendEnrollment": @YES};
    NSDictionary *extendNo = @{@"BKOptionMatchForExtendEnrollment": @NO};
    BiometricMatchOperation *op = [BiometricMatchOperation new];
    assert([server initMatchOperation:op filter:filter options:@{} client:nil] == 0);
    assert(op.stopOnSuccess && !op.noBioLockout);
    assert([server initMatchOperation:op filter:filter options:extendNo client:nil] == 0);
    assert(op.stopOnSuccess && !op.noBioLockout);
    assert([server initMatchOperation:op filter:filter options:extend client:nil] == 0);
    assert(!op.stopOnSuccess && !op.noBioLockout);
    assert([server initMatchOperation:op filter:filter options:@{} client:nil] == 0);
    assert(op.stopOnSuccess && !op.noBioLockout);
    op.forUnlock = YES;
    assert([server initMatchOperation:op filter:filter options:extend client:nil] == 0);
    assert(op.stopOnSuccess && !op.noBioLockout);
    op.forUnlock = NO;
    op.forCredentialSet = YES;
    assert([server initMatchOperation:op filter:filter options:extend client:nil] == 0);
    assert(op.stopOnSuccess && !op.noBioLockout);
    op.forCredentialSet = NO;
    BiometricKitIdentity *other = [BiometricKitIdentity new];
    other.userID = 501;
    other.uuid = [NSUUID UUID];
    bootList.count = 2;
    bootList.items[1].uid = 501;
    bootList.items[1].slot_id = 2;
    [other.uuid getUUIDBytes:bootList.items[1].uuid];
    struct bkdm1_sep_ident second = { .uid = 501 };
    [other.uuid getUUIDBytes:second.uuid];
    assert([server syncTemplateListForUser:501] == ESTALE && !syncCalls);
    assert([server performRemoveIdentityCommand:&second] == ESTALE && !deleteCalls);
    assert([server performRemoveUserDataCommand:501] == ESTALE && !deleteCalls);
    assert([server publishEnrolledIdentity:identity] == EEXIST && catalog.firstObject == identity);
    dropOnSave = true;
    assert([server publishEnrolledIdentity:other] != 0 && notifications == 1);
    assert(catalog.count == 1 && catalog.firstObject == identity);
    dropOnSave = false;
    assert([server publishEnrolledIdentity:other] == 0 && userState == 3);
    assert([server identitiesCount] == 2 && archived.count == 2);
    assert([server checkCatacombForUser:501] == 0 && !syncCalls);
    bootList.items[0].uuid[0] ^= 1;
    assert([server syncTemplateListForUser:501] == ESTALE && !syncCalls);
    assert([server performRemoveIdentityCommand:&second] == ESTALE && !deleteCalls);
    bootList.items[0].uuid[0] ^= 1;
    loadError = EIO;
    assert([server loadCatacombForUser:501] == EIO && !deleteCalls);
    loadError = 0;
    assert([server loadCatacombForUser:501] == 0 && userState == 3);
    deleteError = ENOENT;
    assert([server performRemoveIdentityCommand:&second] == ENOENT && bootList.count == 2);
    deleteError = 0;
    assert([server performRemoveIdentityCommand:&second] == 0 && bootList.count == 1);
    [server removeIdentityObject:other];
    saveError = EIO;
    assert([server saveCatacombForComponents:nil] == EIO && userState == 7);
    assert([server loadCatacombForUser:501] == EBUSY && catalog.count == 1);
    saveError = 0;
    assert([server saveCatacombForComponents:nil] == 0 && userState == 3);
    assert(archived.count == 1 && archived.firstObject == identity);
    assert([server performRemoveIdentityCommand:&second] == ESTALE && deleteCalls == 2);
    /* A second reader must not see the empty intermediate list during a reload. */
    dispatch_semaphore_t reading = dispatch_semaphore_create(0);
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    [catalogLock lock];
    [catalog removeAllObjects];
    BiometricKitXPCServerMesa *reader = server;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
        dispatch_semaphore_signal(reading);
        assert([reader identitiesCount] == 1);
        dispatch_semaphore_signal(done);
    });
    dispatch_semaphore_wait(reading, DISPATCH_TIME_FOREVER);
    assert(dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_MSEC)) != 0);
    [catalog setArray:archived];
    [catalogLock unlock];
    assert(dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC)) == 0);
    [catalog removeAllObjects];
    server = [BiometricKitXPCServerMesa new];
    assert([server readCatacombState] == 0 && userState == 1);
    assert([server loadCatacombForUser:501] == 0 && userState == 3);
    assert([server identitiesCount] == 1 && catalog.firstObject == identity);
    [catalog removeAllObjects];
    readerReady = false;
    server = [BiometricKitXPCServerMesa new];
    unsigned before = writes;
    assert([server prepareMesaCatalog] == 0 && templatesAtBoot && catalog.count == 1);
    assert(syncCalls == 1 && catalog.firstObject == identity && writes == before);
    assert([server checkCatacombForUser:501] == 0 && syncCalls == 1);
    bootList.count = 0;
    assert([server loadCatacombForUser:501] == ESTALE && catalog.firstObject == identity);
    assert(writes == before && deleteCalls == 2);
    [catalog removeAllObjects];
    server = [BiometricKitXPCServerMesa new];
    assert([server prepareMesaCatalog] == 0 && syncCalls == 2);
    assert(!templatesAtBoot && !catalog.count && userState == 3);
    assert([server checkCatacombForUser:501] == 0 && !catalog.count && syncCalls == 2);
    /* First unlock explicitly reloads the archive even when its loaded bit
     * is set. The old name must not become a live identity again. */
    assert([server loadCatacombForUser:501] == 0 && !catalog.count && userState == 3);
    assert([server checkCatacombForUser:501] == 0 && !catalog.count && syncCalls == 2);
    assert(archived.firstObject == identity && writes == before && deleteCalls == 2);
    /* An unreadable index is not a confirmed zero. Keep the server alive but
     * do not allow a subsequent operation to use an unchecked archive. */
    listError = EIO;
    TestMesa *unavailable = [[TestMesa alloc] initWithDeviceFD:-1];
    listError = 0;
    assert(unavailable && [unavailable verifyMesaCatalog] == EIO && !catalog.count);
    assert([unavailable performRemoveUserDataCommand:501] == EIO && deleteCalls == 2);
    assert([unavailable performGetDeviceHardwareStateCommand:NULL] == EIO);
    assert([unavailable saveCatacombForComponents:nil] == EIO && writes == before);
    bootList.count = 1;
    bootList.items[0].uuid[0] ^= 1;
    server = [BiometricKitXPCServerMesa new];
    assert([server prepareMesaCatalog] == ESTALE && syncCalls == 2);
    assert(archived.firstObject == identity && writes == before && deleteCalls == 2);
    bootList.items[0].uuid[0] ^= 1;
    assert(truncate("catalog/user_000001f5.cat", 0) == 0);
    assert([server performGetCatacombStateCommand:buf] != 0 && !buf.length);
    /* The base server appends a replacement before the previous job has finished. */
    commands = dispatch_queue_create("bkdm1-test", DISPATCH_QUEUE_SERIAL);
    BiometricOperation *a = [BiometricOperation new], *b = [BiometricOperation new];
    BiometricOperation *c = [BiometricOperation new];
    active = [NSMutableArray arrayWithObject:a];
    dispatch_sync(commands, ^{
        [server activateDeviceOperation:a];
        a.status = 3;
        [active addObject:b];
        [server activateDeviceOperation:b];
        assert(active.count == 1 && active.firstObject == b);
        b.status = 4;
        [server performCancelCommand];
        [active addObject:c];
        [server activateDeviceOperation:c];
    });
    dispatch_sync(commands, ^{
        assert(active.count == 1 && active.firstObject == c);
        c.status = 4;
        [server performCancelCommand];
    });
    dispatch_sync(commands, ^{ assert(!active.count); });

    /* Wave 3: clearTemplateList drops Loaded so transient reload errors self-heal on checkCatacombForUser:. */
    assert([@"master" writeToFile:@"catalog/master.cat" atomically:YES encoding:NSUTF8StringEncoding error:NULL]);
    assert([@"user" writeToFile:@"catalog/user_000001f5.cat" atomically:YES encoding:NSUTF8StringEncoding error:NULL]);
    bootList.count = 1;
    archived = @[identity];
    [catalog removeAllObjects];
    TestMesa *w3 = [[TestMesa alloc] initWithDeviceFD:-1];
    assert(w3 && [w3 identitiesCount] == 1 && userState == 3);
    [w3 clearTemplateList];
    assert([w3 readCatacombState] == 0 && userState == 1 && !catalog.count);
    assert([w3 checkCatacombForUser:501] == 0 && [w3 identitiesCount] == 1 && userState == 3);

    /* Wave 3: rollbackCommittedEnrollmentUUID authorizes delete ONLY on exact driver == local union {fresh}. */
    bootList.count = 2;
    bootList.items[0].uid = 501;
    [identity.uuid getUUIDBytes:bootList.items[0].uuid];
    bootList.items[1].uid = 501;
    [other.uuid getUUIDBytes:bootList.items[1].uuid];
    unsigned delBefore = deleteCalls;
    /* Mismatched existing identity must refuse delete. */
    bootList.items[0].uuid[0] ^= 1;
    assert([w3 rollbackCommittedEnrollmentUUID:other.uuid forUser:501] == ESTALE && deleteCalls == delBefore);
    bootList.items[0].uuid[0] ^= 1;
    /* Exact local={identity}, driver={identity, other} authorizes deleting ONLY other, restoring clean verify. */
    assert([w3 rollbackCommittedEnrollmentUUID:other.uuid forUser:501] == 0 && deleteCalls == delBefore + 1);
    assert(bootList.count == 1 && [w3 verifyMesaCatalog] == 0);

    /* Wave 3: performLoadCatacombCommand syncs pbioc UUID to persisted config once when changed. */
    uint8_t loadedBytes[16] = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
                                0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01 };
    NSData *loadedData = [NSData dataWithBytes:loadedBytes length:sizeof(loadedBytes)];
    unsigned savesBefore = persistSaves;
    assert([w3 performLoadCatacombCommand:nil inData:loadedData] == 0 && persistSaves == savesBefore + 1);
    assert([w3 performLoadCatacombCommand:nil inData:loadedData] == 0 && persistSaves == savesBefore + 1);

    puts("bkdm1: catalog, publication, restart, operation replacement, rollback and cancellation passed");
    return 0;
}}
'''

if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as td:
        source = Path(td) / 'catalog.m'
        exe = Path(td) / 'catalog-test'
        source.write_text(HARNESS)
        subprocess.run(['xcrun', '--sdk', 'macosx', 'clang', '-fobjc-arc', '-Wall', '-Werror',
                        '-fsanitize=address,undefined', '-I', str(SERVICES), '-framework', 'Foundation',
                        '-framework', 'IOKit', str(source), '-o', str(exe)], check=True)
        subprocess.run([str(exe)], cwd=td, check=True, timeout=15)
