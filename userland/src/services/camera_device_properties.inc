/* Camera property declarations and their owned CoreFoundation values.
 * Included by camera_device.c and the portable allocation-failure fixture. */

/* Consume the caller's +1 reference on both success and failure. */
static bool
put(CFMutableDictionaryRef d, const char *key, CFTypeRef value)
{
	if (value == NULL) {
		return false;
	}
	CFStringRef k = d != NULL ? CFStringCreateWithCString(NULL, key, kCFStringEncodingUTF8) : NULL;

	if (k == NULL) {
		CFRelease(value);
		return false;
	}
	CFDictionarySetValue(d, k, value);
	CFRelease(k);
	CFRelease(value);
	return true;
}

static CFDictionaryRef
new_dict(void)
{
	return CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
}

/* ---- what the device and the stream say they have ---------------------------------------------------- */

struct prop {
	const char *name, *type, *access;
};

static const struct prop stream_props[] = {
	{ "PortType", "String", "ReadOnly" }, { "UniqueID", "String", "ReadOnly" }, { "NonLocalizedName", "String", "ReadOnly" },
	{ "ModuleInfo", "Collection", "ReadOnly" }, { "SensorRawOutputBufferPoolRequirements", "Collection", "ReadOnly" },
	{ "SupportedFormatsArray", "Collection", "ReadOnly" },
	{ "MaxZoomFactor", "Number", "ReadOnly" }, { "SupportedColorSpaces", "Collection", "ReadOnly" },
	{ "HasAutoFocusPositionSensor", "Boolean", "ReadOnly" }, { "Clock", "Clock", "ReadOnly" },
	{ "PixelSize", "Number", "ReadOnly" }, { "FormatIndex", "Number", "ReadWrite" }, { "MinimumFrameRate", "Number", "ReadWrite" }, { "MaximumFrameRate", "Number", "ReadWrite" },
	{ "MaximumAllowedFrameRate", "Number", "ReadWrite" }, { "VideoOutputConfigurations", "Collection", "ReadWrite" },
	{ "VideoOutputsEnabled", "Collection", "ReadWrite" }, { "VideoOutputHandlers", "Collection", "WriteOnly" },
	{ "DeferAdditionOfAttachments", "Boolean", "ReadWrite" },
	{ "ColorSpace", "Number", "ReadWrite" }, { "ZoomFactor", "Number", "ReadWrite" },
	{ "ExposureBias", "Number", "ReadWrite" }, { "DeviceOrientation", "Number", "ReadWrite" }, { "FlashMode", "String", "ReadWrite" },
	{ "StillImageCaptureNow", "Collection", "WriteOnly" }, { "LockAENow", "Boolean", "WriteOnly" }, { "UnlockAENow", "Boolean", "WriteOnly" },
	{ "LockAWBNow", "Boolean", "WriteOnly" }, { "UnlockAWBNow", "Boolean", "WriteOnly" }, { "MaxIntegrationTime", "Number", "ReadWrite" },
	{ "AEMaxGain", "Number", "ReadWrite" }, { "AEMinGain", "Number", "ReadWrite" }, { "FaceDetectionEnabled", "Boolean", "ReadWrite" },
	{ "FaceDetectionConfiguration", "Collection", "ReadWrite" },
	{ "VideoRecordingInProgress", "Boolean", "ReadWrite" }, { "MemoryPoolID", "Number", "ReadWrite" },
	{ "ChromaNoiseReductionEnabled", "Boolean", "ReadWrite" }, { "TemporalNoiseReductionEnabled", "Boolean", "ReadWrite" },
	{ "MultipleOutputSupportEnabled", "Boolean", "ReadWrite" },
	{ "CameraIntrinsicMatrixDeliveryEnabled", "Boolean", "ReadWrite" },
	{ "VideoOutputsColorInfo", "Collection", "ReadOnly" },
	{ "GeometricDistortionCorrectedRects", "Collection", "ReadOnly" },
	{ "RegionOfInterestForCameraControls", "Collection", "ReadWrite" }, { "AEMeteringMode", "Number", "ReadWrite" },
	{ "MaxFrameCoalescingDuration", "Number", "ReadWrite" }, { "LimitAERange", "Boolean", "ReadWrite" },
	{ "TimeMachineSuspendNow", "Boolean", "WriteOnly" }, { "TimeMachineResumeNow", "Boolean", "WriteOnly" },
	/* focus (the wide camera's lens motor; see af_frame()) */
	{ "AutoFocusNow", "Collection", "WriteOnly" }, { "ContinuousAutoFocusNow", "Collection", "WriteOnly" },
	{ "FocusNow", "Collection", "WriteOnly" }, { "PeakTrackingFocusNow", "Collection", "WriteOnly" },
	{ "LockAFNow", "Boolean", "WriteOnly" }, { "ManualFocusNow", "Collection", "WriteOnly" },
	{ "AFWindowParams", "Collection", "ReadWrite" }, { "AutoFocusMode", "Number", "ReadWrite" },
	{ "AFPeakPredictionEnabled", "Boolean", "ReadWrite" }, { "AFSearchPositions", "Collection", "ReadWrite" },
	{ "AFEarlyOutParams", "Collection", "ReadWrite" },
}, device_props[] = {
	{ "StreamArray", "Collection", "ReadOnly" }, { "Clock", "Clock", "ReadOnly" }, { "ClientIsActive", "Boolean", "ReadWrite" },
	{ "SupportedSynchronizedStreamsGroups", "Collection", "ReadOnly" }, { "MemoryPoolID", "Number", "ReadWrite" },
}, torch_props[] = {
	{ "PortType", "String", "ReadOnly" }, { "UniqueID", "String", "ReadOnly" }, { "NonLocalizedName", "String", "ReadOnly" },
	{ "ModuleInfo", "Collection", "ReadOnly" }, { "SupportedFormatsArray", "Collection", "ReadOnly" },
	{ "Clock", "Clock", "ReadOnly" }, { "TorchLevel", "Number", "ReadWrite" },
};

static bool
add_property(CFMutableDictionaryRef all, const struct prop *p)
{
	CFMutableDictionaryRef one = (CFMutableDictionaryRef)new_dict();

	if (one == NULL) {
		return false;
	}
	if (!put(one, "PropertyType", CFStringCreateWithCString(NULL, p->type, kCFStringEncodingUTF8)) ||
	    !put(one, "ReadWriteStatus", CFStringCreateWithCString(NULL, p->access, kCFStringEncodingUTF8))) {
		CFRelease(one);
		return false;
	}
	return put(all, p->name, one);
}

static CFDictionaryRef
supported(const struct prop *p, size_t n)
{
	CFMutableDictionaryRef all = (CFMutableDictionaryRef)new_dict();

	if (all == NULL) {
		return NULL;
	}
	for (size_t i = 0; i < n; i++) {
		if (!add_property(all, &p[i])) {
			CFRelease(all);
			return NULL;
		}
	}
	return all;
}
