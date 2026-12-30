/*
 * iOS 26 (V57 / iPhone18,3) FigCaptureStream format descriptors and SupportedOutputs builders
 * (included by camera_device.c).
 *
 * FigCaptureSourceBackingsProvider resolves every MultiStream FigCaptureStreamFormats entry via
 * csu_resolveFormatIndexForNamedStreamFormat (matching SensorWidth/Height, VideoIsBinned,
 * SensorHDRMode, FrontEndScalerOutputWidth/Height presence and dimensions, VideoMaxFrameRate,
 * SIFREnabled/SIFRBinningFactor, QuadraBinningFactor, and OptimizedForMidFrameSynchronization)
 * and checks SupportedOutputs[*]["SupportedPixelFormats"] against every AVCaptureDeviceFormats
 * and Variants PixelFormatType ('420v', '420f', 'x420', 'x422').
 */

#define PF_420F         0x34323066      /* '420f' */
#define PF_420V         0x34323076      /* '420v' */
#define PF_X420         0x78343230      /* 'x420' */
#define PF_X422         0x78343232      /* 'x422' */
#define PF_XF20         0x78663230      /* 'xf20' */
#define PF_BGRA         0x42475241      /* 'BGRA' */
#define PF_L008         0x4c303038      /* 'L008' */

struct ios26_stream_format_spec {
	uint16_t        sensor_w, sensor_h;
	uint8_t         binned, hdr, fes;
	uint16_t        fes_w, fes_h;
	uint16_t        max_fps;
	uint8_t         sifr, sifr_bin, quadra, midframe;
};

/* V57/AVCaptureSession.plist AVCaptureDevices[0] ("Back Camera", PortTypeBack) */
static const struct ios26_stream_format_spec v57_back_specs[] = {
	{ 2112, 1192, 1, 0, 1, 1536,  864, 240, 0, 0, 0, 0 },
	{ 4224, 3024, 0, 0, 1, 1440, 1080,  60, 1, 2, 0, 0 },
	{ 4224, 3024, 0, 0, 0,    0,    0,  60, 1, 1, 0, 0 },
	{ 4224, 3024, 0, 0, 1, 1920, 1440,  60, 1, 1, 0, 0 },
	{ 4224, 3024, 0, 0, 1, 2464, 1764,  60, 1, 2, 0, 0 },
	{ 4224, 2640, 0, 0, 0,    0,    0,  30, 1, 2, 0, 0 },
	{ 4224, 2640, 0, 0, 1, 2464, 1540,  60, 1, 2, 0, 0 },
	{ 4224, 3024, 0, 0, 0,    0,    0,  30, 1, 2, 0, 0 },
	{ 2112, 1512, 1, 0, 0,    0,    0,   0, 0, 0, 0, 0 },
	{ 4224, 2640, 0, 0, 0,    0,    0,  60, 1, 2, 0, 0 },
	{ 4224, 3024, 0, 0, 0,    0,    0,  60, 1, 2, 0, 0 },
	{ 2112, 1512, 1, 0, 1, 1440, 1080,   0, 0, 0, 0, 0 },
	{ 4224, 3024, 0, 0, 1, 2464, 1764,  30, 1, 2, 0, 0 },
	{ 4224, 3024, 0, 0, 1, 2464, 1764,  30, 1, 1, 0, 0 },
	{ 4224, 2376, 0, 0, 1, 2304, 1296, 120, 0, 0, 0, 0 },
	{ 2112, 1192, 1, 0, 0,    0,    0, 240, 0, 0, 0, 0 },
};

/*
 * V57/FrontUltraWideCamera-DeviceInfoBase.plist + FrontVirtualCamera-DeviceInfoBase.plist
 * (PortTypeFrontSuperWide, shared by Front Ultra Wide Camera and Front Virtual Camera).
 */
static const struct ios26_stream_format_spec v57_front_specs[] = {
	{ 2448, 2448, 1, 0, 1, 1664, 1664,  30, 1, 2, 0, 0 },
	{ 2448, 2448, 1, 0, 1, 2448, 2448,  30, 1, 4, 0, 0 },
	{ 2448, 2448, 1, 0, 0,    0,    0,  30, 1, 2, 0, 0 },
	{ 4896, 4896, 0, 0, 1, 2496, 2496,  60, 0, 0, 0, 0 },
	{ 2448, 1392, 1, 0, 0,    0,    0, 120, 0, 0, 0, 0 },
	{ 4896, 4896, 0, 0, 1, 4608, 4608,  30, 1, 2, 0, 0 },
	{ 3072, 4896, 0, 0, 1, 1560, 2496,  60, 0, 0, 0, 0 },
	{ 4896, 4896, 0, 0, 1, 2496, 2496,  30, 1, 2, 0, 0 },
	{ 1392, 2448, 1, 0, 0,    0,    0, 120, 0, 0, 0, 0 },
	{ 4896, 4896, 0, 0, 1, 4608, 4608,  60, 0, 0, 0, 0 },
	{ 4896, 4896, 0, 0, 1, 1224, 1224,  60, 0, 0, 0, 0 },
	{ 3072, 4896, 0, 0, 1, 2880, 4608,  60, 0, 0, 0, 0 },
	{ 2448, 2448, 1, 0, 1, 2448, 2448,  30, 1, 2, 0, 0 },
	{ 4896, 4896, 0, 0, 1, 4608, 4608,   0, 1, 1, 0, 0 },
	{ 3072, 4896, 0, 0, 1, 1320, 2112,  60, 0, 0, 0, 0 },
	{ 4896, 4896, 0, 0, 1, 4032, 4032,   0, 1, 1, 0, 0 },
	{ 3680, 4896, 0, 0, 1,  852, 1136,  60, 0, 0, 0, 0 },
	{ 4896, 4896, 0, 0, 1, 4032, 4032,  30, 1, 2, 0, 0 },
	{ 1840, 2448, 1, 0, 1, 1080, 1440,  60, 1, 2, 0, 0 },
	{ 3072, 4896, 0, 0, 1, 2520, 4032,  60, 0, 0, 0, 0 },
	{ 1840, 2448, 1, 0, 0,    0,    0,  60, 1, 2, 0, 0 },
	{ 4896, 4896, 0, 0, 1, 2112, 2112,  30, 1, 2, 0, 0 },
	{ 4896, 4896, 0, 0, 1, 2496, 2496,   0, 1, 1, 0, 0 },
	{ 4896, 4896, 0, 0, 1, 2112, 2112,   0, 1, 1, 0, 0 },
	{ 1392, 2448, 1, 0, 1,  864, 1536, 120, 0, 0, 0, 0 },
	{ 1392, 2448, 1, 0, 1,  864, 1536,  60, 1, 2, 0, 0 },
	{ 1392, 2448, 1, 0, 0,    0,    0,  60, 1, 2, 0, 0 },
};

static CFDictionaryRef
output_info(int width, int height, double max_fps)
{
	CFMutableDictionaryRef o = (CFMutableDictionaryRef)new_dict();
	static const uint32_t formats[] = { PF_420F, PF_420V, PF_X420, PF_X422, PF_XF20, PF_BGRA };
	const size_t count = sizeof(formats) / sizeof(formats[0]);
	CFNumberRef pf[sizeof(formats) / sizeof(formats[0])];
	size_t n = 0;

	if (o == NULL) {
		return NULL;
	}
	for (; n < count; n++) {
		pf[n] = number_i(formats[n]);
		if (pf[n] == NULL) {
			break;
		}
	}
	CFArrayRef pfs = n == count ? CFArrayCreate(NULL, (const void **)pf, (CFIndex)n, &kCFTypeArrayCallBacks) : NULL;
	for (size_t i = 0; i < n; i++) {
		CFRelease(pf[i]);
	}
	if (pfs == NULL) {
		CFRelease(o);
		return NULL;
	}
	if (!put(o, "SupportedPixelFormats", pfs) ||
	    !put(o, "NativeWidth", number_i(width)) ||
	    !put(o, "NativeHeight", number_i(height)) ||
	    !put(o, "NativeWidthPostGeometricDistortionCorrection", number_i(width)) ||
	    !put(o, "NativeHeightPostGeometricDistortionCorrection", number_i(height)) ||
	    !put(o, "MaxDownscaleFactor", number_f(32)) ||
	    !put(o, "MaxScaleFactor", number_f(1)) ||
	    !put(o, "MinScaleFactor", number_f(1.0 / 32)) ||
	    !put(o, "OutputWidthAlignmentRequirement", number_i(16)) ||
	    !put(o, "MaxFrameRate", number_f(max_fps)) ||
	    !put(o, "SashimiRawPixelFormat", number_i(PF_BGRA)) ||
	    !put(o, "SushiRawPixelFormat", number_i(PF_BGRA)) ||
	    !put(o, "FocusPixelDataSupported", CFRetain(kCFBooleanFalse)) ||
	    !put(o, "CameraIntrinsicMatrixDeliverySupported", CFRetain(kCFBooleanTrue)) ||
	    !put(o, "GeometricDistortionCorrectionSupported", CFRetain(kCFBooleanTrue))) {
		CFRelease(o);
		return NULL;
	}
	return o;
}

/*
 * IntermediateTap has to be there even though no client of this phone's cameras asks for it:
 * BWMultiStreamCameraSourceNode's reconfiguration bandwidth comparison reads
 * SupportedOutputs[output]["SupportedPixelFormats"] of the active format for PrimaryScaler,
 * SecondaryScaler and IntermediateTap without checking the output is in the session
 * (0x1aee33850/0x1aee339c8 in CMCapture). A missing output reads as an empty pixel format
 * array, FigCapturePixelFormatWithLeastAverageBandwidth picks nothing, and
 * FigCapturePixelFormatBytesPerPixel(0) throws 'Unknown pixel format ()', killing cameracaptured.
 */
static bool
populate_outputs(CFMutableDictionaryRef f, uint32_t width, uint32_t height, double fps)
{
	static const char *const names[] = { "PrimaryScaler", "SecondaryScaler", "IntermediateTap", "StillImage", "StillImageRaw" };
	CFMutableDictionaryRef outputs = (CFMutableDictionaryRef)new_dict();

	if (outputs == NULL) {
		return false;
	}
	for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		CFDictionaryRef output = output_info((int)width, (int)height, fps);
		if (output == NULL) {
			CFRelease(outputs);
			return false;
		}
		if (!put(outputs, names[i], output)) {
			CFRelease(outputs);
			return false;
		}
	}
	return put(f, "SupportedOutputs", outputs);
}

/* Use the same SDR primaries, matrix and transfer as VideoOutputsColorInfo
 * and the pixel buffers. Pixel format depth alone is not an HDR signal. */
static CFDictionaryRef colour_attachments_for(int32_t color_space, uint32_t pf, uint32_t width, uint32_t height);

static CFMutableDictionaryRef
new_stream_format(uint32_t width, uint32_t height)
{
	CFDictionaryRef colours = colour_attachments_for(0, PF_420F, width, height);
	CMVideoFormatDescriptionRef fd = NULL;

	if (colours == NULL) {
		return NULL;
	}
	OSStatus status = CMVideoFormatDescriptionCreate(NULL, PF_420F, (int32_t)width, (int32_t)height,
	    colours, &fd);
	if (status != 0 || fd == NULL) {
		say("cannot create camera format %ux%u (%d)", width, height, (int)status);
		return NULL;
	}
	CFMutableDictionaryRef f = (CFMutableDictionaryRef)new_dict();
	if (f == NULL) {
		CFRelease(fd);
		return NULL;
	}
	if (!put(f, "FormatDescription", fd)) {
		CFRelease(f);
		return NULL;
	}
	return f;
}

static CFDictionaryRef
native_format(const struct annibale_camera_profile *profile, uint32_t width, uint32_t height, double field_of_view)
{
	CFMutableDictionaryRef f = new_stream_format(width, height);
	double fps = profile->fps_milli / 1000.0;

	if (f == NULL) {
		return NULL;
	}
	if (!put(f, "VideoMinFrameRate", number_f(fps)) ||
	    !put(f, "VideoMaxFrameRate", number_f(fps)) ||
	    !put(f, "VideoRawBitDepth", number_i(10)) ||
	    !put(f, "VideoMaxWidth", number_i(width)) ||
	    !put(f, "VideoMaxHeight", number_i(height)) ||
	    !put(f, "VideoFieldOfView", number_f(field_of_view)) ||
	    !put(f, "Experimental", CFRetain(kCFBooleanFalse)) ||
	    !put(f, "VideoIsBinned", CFRetain(kCFBooleanFalse)) ||
	    !put(f, "SensorHDRMode", number_i(0)) ||
	    !put(f, "SIFREnabled", CFRetain(kCFBooleanFalse)) ||
	    !put(f, "QuadraBinningFactor", number_i(0)) ||
	    !put(f, "OptimizedForMidFrameSynchronization", CFRetain(kCFBooleanFalse)) ||
	    !put(f, "SensorWidth", number_i(profile->width)) ||
	    !put(f, "SensorHeight", number_i(profile->height)) ||
	    !put(f, "SashimiRawPixelFormat", number_i(PF_BGRA)) ||
	    !put(f, "SushiRawPixelFormat", number_i(PF_BGRA)) ||
	    !put(f, "FocusPixelDataSupported", CFRetain(kCFBooleanFalse)) ||
	    !put(f, "CameraIntrinsicMatrixDeliverySupported", CFRetain(kCFBooleanTrue)) ||
	    !put(f, "SensorCropWidth", number_i(profile->width)) ||
	    !put(f, "SensorCropHeight", number_i(profile->height)) ||
	    !put(f, "PreGDCSensorCropWidth", number_i(profile->width)) ||
	    !put(f, "PreGDCSensorCropHeight", number_i(profile->height)) ||
	    !put(f, "PostGDCCropWidth", number_i(width)) ||
	    !put(f, "PostGDCCropHeight", number_i(height)) ||
	    !put(f, "GeometricDistortionCorrectedNativeWidth", number_i(width)) ||
	    !put(f, "GeometricDistortionCorrectedNativeHeight", number_i(height)) ||
	    !put(f, "FrontEndScalerOutputWidth", number_i(width)) ||
	    !put(f, "FrontEndScalerOutputHeight", number_i(height)) ||
	    !populate_outputs(f, width, height, fps)) {
		CFRelease(f);
		return NULL;
	}
	return f;
}

static CFDictionaryRef
v57_stream_format(const struct ios26_stream_format_spec *sp, double field_of_view)
{
	uint32_t out_w = sp->fes ? sp->fes_w : sp->sensor_w;
	uint32_t out_h = sp->fes ? sp->fes_h : sp->sensor_h;
	double max_fps = sp->max_fps > 0 ? (double)sp->max_fps : 60.0;

	CFMutableDictionaryRef f = new_stream_format(out_w, out_h);
	if (f == NULL) {
		return NULL;
	}
	if (!put(f, "VideoMinFrameRate", number_f(1.0)) ||
	    !put(f, "VideoMaxFrameRate", number_f(max_fps)) ||
	    !put(f, "VideoRawBitDepth", number_i(10)) ||
	    !put(f, "VideoMaxWidth", number_i(out_w)) ||
	    !put(f, "VideoMaxHeight", number_i(out_h)) ||
	    !put(f, "VideoFieldOfView", number_f(field_of_view)) ||
	    !put(f, "Experimental", CFRetain(kCFBooleanFalse)) ||
	    !put(f, "SensorWidth", number_i(sp->sensor_w)) ||
	    !put(f, "SensorHeight", number_i(sp->sensor_h)) ||
	    !put(f, "VideoIsBinned", CFRetain(sp->binned ? kCFBooleanTrue : kCFBooleanFalse)) ||
	    !put(f, "SensorHDRMode", number_i(sp->hdr ? 1 : 0)) ||
	    (sp->fes && !put(f, "FrontEndScalerOutputWidth", number_i(sp->fes_w))) ||
	    (sp->fes && !put(f, "FrontEndScalerOutputHeight", number_i(sp->fes_h))) ||
	    !put(f, "QuadraBinningFactor", number_i(sp->quadra)) ||
	    !put(f, "SIFREnabled", CFRetain(sp->sifr ? kCFBooleanTrue : kCFBooleanFalse)) ||
	    (sp->sifr && !put(f, "SIFRBinningFactor", number_i(sp->sifr_bin))) ||
	    !put(f, "OptimizedForMidFrameSynchronization", CFRetain(sp->midframe ? kCFBooleanTrue : kCFBooleanFalse)) ||
	    !put(f, "SashimiRawPixelFormat", number_i(PF_BGRA)) ||
	    !put(f, "SushiRawPixelFormat", number_i(PF_BGRA)) ||
	    !put(f, "FocusPixelDataSupported", CFRetain(kCFBooleanFalse)) ||
	    !put(f, "CameraIntrinsicMatrixDeliverySupported", CFRetain(kCFBooleanTrue)) ||
	    !put(f, "SensorCropWidth", number_i(sp->sensor_w)) ||
	    !put(f, "SensorCropHeight", number_i(sp->sensor_h)) ||
	    !put(f, "PreGDCSensorCropWidth", number_i(sp->sensor_w)) ||
	    !put(f, "PreGDCSensorCropHeight", number_i(sp->sensor_h)) ||
	    !put(f, "PostGDCCropWidth", number_i(out_w)) ||
	    !put(f, "PostGDCCropHeight", number_i(out_h)) ||
	    !put(f, "GeometricDistortionCorrectedNativeWidth", number_i(out_w)) ||
	    !put(f, "GeometricDistortionCorrectedNativeHeight", number_i(out_h)) ||
	    !populate_outputs(f, out_w, out_h, max_fps)) {
		CFRelease(f);
		return NULL;
	}
	return f;
}

static CFArrayRef
build_stream_formats(const struct annibale_camera_profile *profile, double field_of_view)
{
	CFArrayRef arr = NULL;
	CFDictionaryRef list[40];
	_Static_assert(3 + sizeof(v57_back_specs) / sizeof(v57_back_specs[0]) <= sizeof(list) / sizeof(list[0]),
	    "back camera format table too large");
	_Static_assert(3 + sizeof(v57_front_specs) / sizeof(v57_front_specs[0]) <= sizeof(list) / sizeof(list[0]),
	    "front camera format table too large");
	CFIndex nf = 0;

	if (profile != NULL) {
		uint32_t sizes[3][2] = { { profile->width, profile->height }, { 1920, 1080 }, { 1280, 720 } };
		const struct ios26_stream_format_spec *specs = NULL;
		size_t nspecs = 0;

		for (int i = 0; i < 3; i++) {
			list[nf] = native_format(profile, sizes[i][0], sizes[i][1], field_of_view);
			if (list[nf] == NULL) {
				goto done;
			}
			nf++;
		}
		if (profile->sensor == 1) {
			specs = v57_back_specs;
			nspecs = sizeof(v57_back_specs) / sizeof(v57_back_specs[0]);
		} else if (profile->sensor == 2) {
			specs = v57_front_specs;
			nspecs = sizeof(v57_front_specs) / sizeof(v57_front_specs[0]);
		}
		for (size_t i = 0; i < nspecs; i++) {
			list[nf] = v57_stream_format(&specs[i], field_of_view);
			if (list[nf] == NULL) {
				goto done;
			}
			nf++;
		}
	}
	/* A partial list would silently renumber the graph's FormatIndex. */
	arr = CFArrayCreate(NULL, (const void **)list, nf, &kCFTypeArrayCallBacks);
done:
	for (CFIndex i = 0; i < nf; i++) {
		CFRelease(list[i]);
	}
	return arr;
}

/*
 * Per-output CVPixelBuffer color attachments matching 23G90 CMCapture BWVideoFormat
 * (0x1ae9c82bc, 0x1aea92ae8) and BWVideoCompressorNode (0x1aee1bd28):
 *   index 0: sRGB + BT.601 ('420f', 'xf20', or SD '420v')
 *   index 1: sRGB + BT.709 (HD video-range '420v', 'x420', 'x422')
 *   index 2: P3_D65 + BT.601 (wide color + full range / SD)
 *   index 3: P3_D65 + BT.709 (wide color + HD video range)
 */
static CFDictionaryRef
colour_attachments_for(int32_t color_space, uint32_t pf, uint32_t width, uint32_t height)
{
	static CFDictionaryRef table[4];
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		const void *keys[] = { kCVImageBufferColorPrimariesKey, kCVImageBufferYCbCrMatrixKey,
		    kCVImageBufferTransferFunctionKey };
		for (int i = 0; i < 4; i++) {
			const void *values[] = {
				(i & 2) ? kCVImageBufferColorPrimaries_P3_D65 : kCVImageBufferColorPrimaries_ITU_R_709_2,
				(i & 1) ? kCVImageBufferYCbCrMatrix_ITU_R_709_2 : kCVImageBufferYCbCrMatrix_ITU_R_601_4,
				kCVImageBufferTransferFunction_ITU_R_709_2
			};
			table[i] = CFDictionaryCreate(NULL, keys, values, 3, &kCFTypeDictionaryKeyCallBacks,
			    &kCFTypeDictionaryValueCallBacks);
		}
	});
	int idx = (annibale_cam_color_space_is_wide(color_space) ? 2 : 0) |
	    (annibale_cam_output_uses_bt709(pf, width, height) ? 1 : 0);
	return table[idx];
}

static bool
dict_u32(CFDictionaryRef d, CFStringRef key, uint32_t *out)
{
	CFTypeRef v = d != NULL ? CFDictionaryGetValue(d, key) : NULL;
	int64_t n = 0;

	if (v != NULL && CFGetTypeID(v) == CFNumberGetTypeID() &&
	    CFNumberGetValue((CFNumberRef)v, kCFNumberSInt64Type, &n) && n > 0 && n <= UINT32_MAX) {
		*out = (uint32_t)n;
		return true;
	}
	return false;
}

static void
output_config_geometry(CFDictionaryRef config, uint32_t *pf, uint32_t *width, uint32_t *height)
{
	*pf = PF_420F;
	*width = 0;
	*height = 0;
	if (config == NULL) {
		return;
	}
	bool has_pf = dict_u32(config, CFSTR("PixelFormat"), pf);
	bool has_w = dict_u32(config, CFSTR("Width"), width);
	bool has_h = dict_u32(config, CFSTR("Height"), height);
	if (has_pf && has_w && has_h) {
		return;
	}
	CFTypeRef pool = CFDictionaryGetValue(config, CFSTR("BufferPool"));
	if (pool != NULL && CFGetTypeID(pool) == CVPixelBufferPoolGetTypeID()) {
		CFDictionaryRef attrs = CVPixelBufferPoolGetPixelBufferAttributes((CVPixelBufferPoolRef)pool);
		if (attrs != NULL) {
			if (!has_pf) {
				(void)dict_u32(attrs, kCVPixelBufferPixelFormatTypeKey, pf);
			}
			if (!has_w) {
				(void)dict_u32(attrs, kCVPixelBufferWidthKey, width);
			}
			if (!has_h) {
				(void)dict_u32(attrs, kCVPixelBufferHeightKey, height);
			}
		}
	}
}

/* Column-major simd_float3x3 (3 x float4 = 48 bytes) matching Apple's
 * kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix ("CameraIntrinsicMatrix"). */
static CFDataRef
camera_intrinsic_matrix_data(size_t width, size_t height, double hfov_deg)
{
	if (width == 0 || height == 0) {
		return NULL;
	}
	double fov = (hfov_deg > 10.0 && hfov_deg < 170.0) ? hfov_deg : 69.4;
	double half_rad = (fov * 3.14159265358979323846 / 180.0) * 0.5;
	float f = (float)(((double)width * 0.5) / tan(half_rad));
	float cx = (float)((double)width * 0.5);
	float cy = (float)((double)height * 0.5);
	float mat[12] = {
		f,    0.0f, 0.0f, 0.0f,
		0.0f, f,    0.0f, 0.0f,
		cx,   cy,   1.0f, 0.0f,
	};
	return CFDataCreate(NULL, (const UInt8 *)mat, (CFIndex)sizeof(mat));
}
