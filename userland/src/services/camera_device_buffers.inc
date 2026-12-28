/* CoreVideo plane layout shared by the ISP and same-frame scaler reuse.
 * A pool can return a valid object without a usable CPU mapping. Do not
 * publish or retain an unwritten buffer as a preview or recording frame. */
static bool
lock_picture(CVPixelBufferRef pb, uint32_t pf, uint32_t width, uint32_t height, bool read_only)
{
	const unsigned flags = read_only ? kCVPixelBufferLock_ReadOnly : 0;
	if (CVPixelBufferLockBaseAddress(pb, flags) != kCVReturnSuccess) {
		return false;
	}
	bool ok = false;
	if (width != 0 && height != 0 && CVPixelBufferGetPixelFormatType(pb) == pf &&
	    CVPixelBufferGetWidth(pb) == width && CVPixelBufferGetHeight(pb) == height) {
		if (pf == PF_BGRA) {
			ok = CVPixelBufferGetPlaneCount(pb) == 0 && CVPixelBufferGetBaseAddress(pb) != NULL &&
			    CVPixelBufferGetBytesPerRow(pb) >= (size_t)width * 4;
		} else if ((pf == PF_420F || pf == PF_420V || pf == PF_X420 || pf == PF_XF20 || pf == PF_X422) &&
		    CVPixelBufferGetPlaneCount(pb) == 2) {
			size_t bps = (pf == PF_420F || pf == PF_420V) ? 1 : 2;
			size_t uv_w = CVPixelBufferGetWidthOfPlane(pb, 1);
			size_t uv_h = CVPixelBufferGetHeightOfPlane(pb, 1);
			ok = CVPixelBufferGetBaseAddressOfPlane(pb, 0) != NULL &&
			    CVPixelBufferGetBaseAddressOfPlane(pb, 1) != NULL &&
			    CVPixelBufferGetHeightOfPlane(pb, 0) >= height &&
			    CVPixelBufferGetBytesPerRowOfPlane(pb, 0) >= (size_t)width * bps &&
			    uv_w >= ((size_t)width + 1) / 2 &&
			    uv_h >= (pf == PF_X422 ? height : ((size_t)height + 1) / 2) &&
			    uv_w <= CVPixelBufferGetBytesPerRowOfPlane(pb, 1) / (2 * bps);
		}
	}
	if (!ok) {
		CVPixelBufferUnlockBaseAddress(pb, flags);
	}
	return ok;
}

static void
copy_plane_rows(uint8_t *dst, size_t dst_stride, const uint8_t *src, size_t src_stride, size_t row_bytes, size_t rows)
{
	for (size_t y = 0; y < rows; y++) {
		memcpy(dst + y * dst_stride, src + y * src_stride, row_bytes);
	}
}

/*
 * Copy an already-rendered moving picture from the same sensor frame when another active
 * output (for example PrimaryScaler + SecondaryScaler + IntermediateTap during video capture)
 * asks for the exact same pixel format and dimensions. Avoids repeating full CPU Bayer RAW10
 * demosaic while keeping per-output pixels bit-exact.
 */
static bool
copy_rendered_picture(CVPixelBufferRef dst, CVPixelBufferRef src, uint32_t pf, uint32_t width, uint32_t height)
{
	if (dst == src) {
		return true;
	}
	if (!lock_picture(src, pf, width, height, true)) {
		return false;
	}
	if (!lock_picture(dst, pf, width, height, false)) {
		CVPixelBufferUnlockBaseAddress(src, kCVPixelBufferLock_ReadOnly);
		return false;
	}
	bool ok = false;
	if (pf == PF_BGRA) {
		copy_plane_rows(CVPixelBufferGetBaseAddress(dst), CVPixelBufferGetBytesPerRow(dst),
		    CVPixelBufferGetBaseAddress(src), CVPixelBufferGetBytesPerRow(src), (size_t)width * 4, height);
		ok = true;
	} else if (CVPixelBufferGetWidthOfPlane(dst, 1) == CVPixelBufferGetWidthOfPlane(src, 1) &&
	    CVPixelBufferGetHeightOfPlane(dst, 1) == CVPixelBufferGetHeightOfPlane(src, 1)) {
		size_t bps = (pf == PF_420F || pf == PF_420V) ? 1 : 2;
		for (size_t i = 0; i < 2; i++) {
			size_t samples = i ? 2 * CVPixelBufferGetWidthOfPlane(src, 1) : width;
			size_t rows = i ? CVPixelBufferGetHeightOfPlane(src, 1) : height;
			copy_plane_rows(CVPixelBufferGetBaseAddressOfPlane(dst, i), CVPixelBufferGetBytesPerRowOfPlane(dst, i),
			    CVPixelBufferGetBaseAddressOfPlane(src, i), CVPixelBufferGetBytesPerRowOfPlane(src, i),
			    samples * bps, rows);
		}
		ok = true;
	}
	if (CVPixelBufferUnlockBaseAddress(dst, 0) != kCVReturnSuccess) {
		ok = false;
	}
	CVPixelBufferUnlockBaseAddress(src, kCVPixelBufferLock_ReadOnly);
	return ok;
}
