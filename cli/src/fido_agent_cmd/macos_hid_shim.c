// Thin C shim over IOHIDUserDevice (macOS virtual HID).
//
// IOHIDUserDevice's report callbacks are Objective-C blocks. Creating blocks
// and their runtime metadata from Rust is fragile; this shim owns the block
// literals (built with -fblocks) and exposes a plain C function-pointer ABI to
// Rust. Compiled only for macOS targets by cli/build.rs.
//
// NOTE: IOHIDUserDeviceCreateWithProperties requires the managed entitlement
// `com.apple.developer.hid.virtual.device`; without it the call returns NULL.

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/hidsystem/IOHIDUserDevice.h>
#include <dispatch/dispatch.h>
#include <mach/mach_time.h>

typedef void (*p43_report_cb)(void *ctx, uint32_t report_type, uint32_t report_id,
                              const uint8_t *report, long report_length);

typedef struct {
    p43_report_cb cb;
    void *ctx;
} p43_hid_state;

static int g_p43_verbose = 0;

void p43_hid_set_verbose(int v) {
    g_p43_verbose = v;
}

static CFNumberRef make_i32(int32_t v) {
    return CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &v);
}

static CFNumberRef make_i64(int64_t v) {
    return CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt64Type, &v);
}

// Returns an activated IOHIDUserDeviceRef, or NULL. The state block context is
// heap-allocated and intentionally kept for the life of the process.
void *p43_hid_create(const uint8_t *desc, long desc_len, int32_t vendor_id,
                     int32_t product_id, int32_t usage_page, int32_t usage,
                     p43_report_cb cb, void *ctx) {
    CFDataRef desc_data = CFDataCreate(kCFAllocatorDefault, desc, (CFIndex)desc_len);
    CFNumberRef vid = make_i32(vendor_id);
    CFNumberRef pid = make_i32(product_id);
    CFNumberRef upage = make_i32(usage_page);
    CFNumberRef uusage = make_i32(usage);
    CFNumberRef version = make_i64(1);

    // CFSTR constants are immortal and must not be released.
    const void *keys[] = {
        CFSTR("ReportDescriptor"), CFSTR("VendorID"), CFSTR("ProductID"),
        CFSTR("PrimaryUsagePage"), CFSTR("PrimaryUsage"), CFSTR("Transport"),
        CFSTR("Product"), CFSTR("SerialNumber"), CFSTR("VersionNumber"),
    };
    const void *vals[] = {
        desc_data, vid, pid, upage, uusage, CFSTR("USB"),
        CFSTR("p43 Virtual FIDO2 Authenticator"), CFSTR("p43-fido-0001"),
        version,
    };

    CFDictionaryRef props = CFDictionaryCreate(
        kCFAllocatorDefault, keys, vals, 9, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);

    IOHIDUserDeviceRef dev = NULL;
    if (props) {
        dev = IOHIDUserDeviceCreateWithProperties(kCFAllocatorDefault, props, 0);
    }

    if (dev) {
        p43_hid_state *st = calloc(1, sizeof(*st));
        st->cb = cb;
        st->ctx = ctx;

        // Host -> device (OUT / SET_REPORT): browser sends CTAP HID packets.
        IOHIDUserDeviceRegisterSetReportBlock(
            dev, ^IOReturn(IOHIDReportType type, uint32_t reportID,
                            const uint8_t *report, CFIndex len) {
                if (g_p43_verbose) {
                    fprintf(stderr,
                            "[p43::hid::shim] set_report type=%u id=%u len=%ld\n",
                            (unsigned)type, reportID, (long)len);
                }
                if (st->cb) {
                    st->cb(st->ctx, (uint32_t)type, reportID, report, (long)len);
                }
                return kIOReturnSuccess;
            });

        // Device -> host feature GET_REPORT: return zeroed bytes. The report
        // descriptor is already supplied via properties.
        IOHIDUserDeviceRegisterGetReportBlock(
            dev, ^IOReturn(IOHIDReportType type, uint32_t reportID,
                            uint8_t *report, CFIndex *len) {
                if (g_p43_verbose) {
                    fprintf(stderr,
                            "[p43::hid::shim] get_report type=%u id=%u len=%ld\n",
                            (unsigned)type, reportID, len ? (long)*len : 0L);
                }
                (void)type;
                (void)reportID;
                if (report && len && *len > 0) {
                    CFIndex n = *len < 64 ? *len : 64;
                    memset(report, 0, (size_t)n);
                }
                return kIOReturnSuccess;
            });

        IOHIDUserDeviceSetDispatchQueue(dev, dispatch_get_main_queue());
        IOHIDUserDeviceActivate(dev);
    }

    if (props) CFRelease(props);
    if (desc_data) CFRelease(desc_data);
    if (vid) CFRelease(vid);
    if (pid) CFRelease(pid);
    if (upage) CFRelease(upage);
    if (uusage) CFRelease(uusage);
    if (version) CFRelease(version);

    return dev ? (void *)dev : NULL;
}

// Device -> host input report (our CTAP HID reply).
int p43_hid_send(void *device, const uint8_t *report, long len) {
    IOHIDUserDeviceRef dev = (IOHIDUserDeviceRef)device;
    IOReturn r = IOHIDUserDeviceHandleReportWithTimeStamp(
        dev, mach_absolute_time(), report, (CFIndex)len);
    return (int)r;
}

typedef struct {
    IOHIDUserDeviceRef dev;
    uint8_t report[64];
    long len;
} p43_send_ctx;

// Send an input report on the main dispatch queue. IOHIDUserDevice is scheduled
// on the main queue, and reports must be delivered there (not from a worker).
void p43_hid_send_main(void *device, const uint8_t *report, long len) {
    p43_send_ctx *c = calloc(1, sizeof(*c));
    if (!c) return;
    c->dev = (IOHIDUserDeviceRef)device;
    c->len = len < 64 ? len : 64;
    memcpy(c->report, report, (size_t)c->len);
    dispatch_async(dispatch_get_main_queue(), ^{
        IOReturn r = IOHIDUserDeviceHandleReportWithTimeStamp(
            c->dev, mach_absolute_time(), c->report, (CFIndex)c->len);
        if (g_p43_verbose) {
            fprintf(stderr, "[p43::hid::shim] handle_report rc=%d len=%ld\n",
                    (int)r, c->len);
        }
        free(c);
    });
}

// Runs the main dispatch queue; never returns.
void p43_hid_run(void) {
    dispatch_main();
}
