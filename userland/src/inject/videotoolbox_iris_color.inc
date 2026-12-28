/* Propagate only the active stream’s colour tags to recycled pixel buffers. */
static void
iris_set_color_tags(CMVideoFormatDescriptionRef format, CVPixelBufferRef buffer)
{
	const CFStringRef keys[] = { kCMFormatDescriptionExtension_ColorPrimaries,
	    kCMFormatDescriptionExtension_TransferFunction, kCMFormatDescriptionExtension_YCbCrMatrix };
	const CFStringRef tags[] = { kCVImageBufferColorPrimariesKey,
	    kCVImageBufferTransferFunctionKey, kCVImageBufferYCbCrMatrixKey };
	for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i) {
		CFTypeRef value = CMFormatDescriptionGetExtension(format, keys[i]);
		if (value && CFGetTypeID(value) == CFStringGetTypeID()) {
			CVBufferSetAttachment(buffer, tags[i], value, kCVAttachmentMode_ShouldPropagate);
		} else {
			/* A recycled surface may still carry the previous stream's tag. */
			CVBufferRemoveAttachment(buffer, tags[i]);
		}
	}
}
