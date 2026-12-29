/* Additional cases for the extracted production IOSurface copy code. */
struct copies {
    struct rwa_device dev;
    struct rwa_buffer buffers[3];
    struct rwa_texture textures[3];
    struct pipe_resource res[3];
};

static void copies_init(struct copies *c, unsigned count) {
    memset(c, 0, sizeof(*c));
#ifdef __linux__
    uint8_t *mirror = surface_a;
#else
    static uint8_t mirror[256];
#endif
    memset(mirror, 0x17, 256);
    for (unsigned i = 0; i < count; ++i)
        make_wrapper(&c->dev, &c->buffers[i], mirror, 256, 8, 32, 4, 4, &c->textures[i], &c->res[i]);
    memset(c->textures[0].pixels, 0xba, 64);
    mark_written(&c->textures[0]);
    g_uploads = g_downloads = 0;
}

static void copies_free(struct copies *c, unsigned count) {
    for (unsigned i = 0; i < count; ++i) {
        assert(c->textures[i].references == 1 && c->buffers[i].references == 1);
        assert(c->textures[i].backing->refs == 1);
        free(c->textures[i].backing);
        free(c->textures[i].pixels);
        free(c->buffers[i].map);
    }
}

static void check_view_alias(void) {
    struct copies c;
    copies_init(&c, 2);
    char why[128] = {0};
    /* Nested views are flattened onto the original storage by rwa_texture_view. */
    struct rwa_texture view = { .device = &c.dev, .storage_owner = &c.textures[1] };
    assert(buffer_texture_sync_aliases(&view, why, sizeof(why)) == 0);
    assert(g_downloads == 1 && g_uploads == 1 && c.textures[1].pixels[63] == 0xba);
    assert(buffer_texture_sync_aliases(&view, why, sizeof(why)) == 0);
    assert(g_downloads == 1 && g_uploads == 1);
    copies_free(&c, 2);
}

static void check_map_retry(void) {
    struct copies c;
    copies_init(&c, 2);
    char why[128] = {0};
    struct rwa_texture *dst = &c.textures[1];
    struct pipe_resource buffer_resource = { .width0 = 256, .height0 = 1 };
    c.buffers[1].res = &buffer_resource;
    uint64_t prior = dst->backing->hash, mirror_hash = c.buffers[1].mirror_hash;
    const uint8_t *mapping = c.buffers[1].map;
    uint8_t *mirror = c.buffers[1].mirror;
    refuse_map = true;
    assert(buffer_texture_sync_aliases(dst, why, sizeof(why)) != 0);
    assert(g_uploads == 0 && g_downloads == 1 && dst->pixels[0] == 0x17);
    assert(mirror[8] == 0xba && mapping[8] == 0x17 && c.buffers[1].mirror_hash == mirror_hash);
    assert(dst->backing->hash == prior && dst->alias_pending);
    /* Aliased mirrors refresh the entire source, not just the texture rows. */
    assert(last_offset == 0 && last_span == c.buffers[1].size);
    assert(mapped == 0 && unmapped == 0 && c.dev.written_buffer_textures == 0);
    /* No more writer exists: neither repeated failure nor retry may take the clean fast path. */
    assert(buffer_texture_sync_aliases(dst, why, sizeof(why)) != 0);
    assert(mapping[8] == 0x17 && c.buffers[1].mirror_hash == mirror_hash);
    mirror[8] = 0x36;
    refuse_map = false;
    refuse_write = true;
    assert(buffer_texture_sync_aliases(dst, why, sizeof(why)) != 0);
    assert(mapped == 1 && unmapped == 1 && g_uploads == 0);
    assert(mapping[8] == 0x36 && dst->pixels[0] == 0x17 && dst->alias_pending);
    mirror[8] = 0x64;
    refuse_write = false;
    assert(buffer_texture_sync_aliases(dst, why, sizeof(why)) == 0);
    assert(mapped == 2 && unmapped == 2 && g_uploads == 1 && dst->pixels[63] == 0xba);
    assert(mapping[8] == 0x64 && dst->pixels[0] == 0x64 && !dst->alias_pending);
    assert(buffer_texture_sync_aliases(dst, why, sizeof(why)) == 0 && mapped == 2);
    assert(g_uploads == 1 && g_downloads == 1);
    /* A failed periodic refresh also has to retry before the first sample. */
    mirror[8] = 0x2f;
    refuse_map = true;
    rwa_buffer_textures_refresh(&c.dev);
    assert(dst->pixels[0] == 0x64);
    assert(last_offset == 8 && last_span == 128);
    refuse_map = false;
    assert(buffer_texture_sync_aliases(dst, why, sizeof(why)) == 0);
    assert(dst->pixels[0] == 0x2f && mapped == 3 && unmapped == 3);
    copies_free(&c, 2);
}

static void check_three_wrappers(void) {
    struct copies c;
    copies_init(&c, 3);
    char why[128] = {0};
    assert(buffer_texture_sync_aliases(&c.textures[1], why, sizeof(why)) == 0);
    assert(c.dev.written_buffer_textures == 0);
    assert(buffer_texture_sync_aliases(&c.textures[2], why, sizeof(why)) == 0);
    assert(c.textures[1].pixels[0] == 0xba && c.textures[2].pixels[63] == 0xba);
    assert(g_downloads == 1 && g_uploads == 2);
    copies_free(&c, 3);
}

static void check_padded_rows(void) {
    static const struct { unsigned width, height, size, row; } cases[] = {
        { 122, 122, 8, 992 }, { 154, 154, 8, 1248 }, { 308, 70, 4, 1248 }, { 1206, 73, 4, 4832 },
    };
    for (unsigned c = 0; c < ARRAY_SIZE(cases); ++c) {
        unsigned w = cases[c].width, h = cases[c].height, bpp = cases[c].size;
        size_t pitch = cases[c].row, active = w * bpp, offset = 32, span = h * pitch;
        uint8_t *data = malloc(offset + span + 7), *pixels = malloc(active * h);
        memset(data, 0xcd, offset + span + 7);
        memset(pixels, 0, active * h);
        struct rwa_device dev = { .pipe = &cpu };
        struct pipe_resource r = { .width0 = w, .height0 = h, .format = bpp, .pixels = pixels };
        struct rwa_texture t = { .references = 1, .device = &dev, .res = &r, .layers = 1, .pixels = pixels };
        struct rwa_buffer buffer = { .device = &dev, .map = data, .size = offset + span };
        struct rwa_buffer_texture bt = { .texture = &t, .source = &buffer, .row_bytes = pitch, .offset = offset };
        char why[128] = {0};
        for (unsigned y = 0; y < h; ++y)
            memset(data + offset + y * pitch, (uint8_t)(y + 1), active);
        assert(buffer_texture_upload(&bt, why, sizeof(why)) == 0);
        for (unsigned y = 0; y < h; ++y)
            assert(!memcmp(data + offset + y * pitch, pixels + y * active, active));
        memset(pixels, 0xce, active * h);
        assert(buffer_texture_download(&bt, why, sizeof(why)) == 0);
        for (unsigned y = 0; y < h; ++y)
            for (size_t x = 0; x < pitch; ++x)
                assert(data[offset + y * pitch + x] == (x < active ? 0xce : 0xcd));
        assert(data[offset - 1] == 0xcd && data[offset + span] == 0xcd);
        buffer.size--;
        assert(buffer_texture_upload(&bt, why, sizeof(why)) != 0);
        free(data);
        free(pixels);
    }
}

/* Two single-channel wrappers (R8/A8) of the same padded atlas. A disjoint
 * replaceRegion must not put old, opaque pixels back into the new mask. */
static void check_coverage_update(unsigned pitch, bool drained) {
    enum { H = 6, MAX_PITCH = 416, MASK_W = 21 };
    uint8_t atlas[H * MAX_PITCH], expected[sizeof(atlas)], pixels[2][sizeof(atlas)];
    const unsigned width = pitch - 31, left = width / 2 - MASK_W / 2;
    /* Synthetic antialiased strokes and counters; the center column is
     * an independent 00 20 40 60 80 c0 coverage ramp. */
    const uint8_t mask[H][MASK_W] = {
        /*      m                       ramp       0                  8 */
        {192,160,255,160, 32,160,255,160,  0,0,   0,0, 128,255,255,128,0, 128,255,255,128},
        {255, 64,  0, 64,192, 64,  0, 64,192,0,  32,0, 224,  0,  0,224,0, 224,  0,  0,224},
        {255,  0,  0,  0,192,  0,  0,  0,224,0,  64,0, 224,  0,  0,224,0, 128,192,192,128},
        {255,  0,  0,  0,192,  0,  0,  0,224,0,  96,0, 224,  0,  0,224,0, 192, 32, 32,192},
        {255,  0,  0,  0,192,  0,  0,  0,224,0, 128,0, 224,  0,  0,224,0, 224,  0,  0,224},
        {192,  0,  0,  0,128,  0,  0,  0,160,0, 192,0, 128,255,255,128,0, 128,255,255,128},
    };
    const uint8_t patch[2][3] = { { 0x1a, 0x2b, 0xdd }, { 0x3c, 0x4d, 0xdd } };
    const unsigned pos[] = { left, 0, 0 }, size[] = { MASK_W, H, 1 };
    const unsigned corner[] = { width - 2, 1, 0 }, rect[] = { 2, 2, 1 };
    struct copies c = { .dev.pipe = &cpu };
    struct pipe_resource bo = { .width0 = pitch * H, .height0 = 1 };
    struct rwa_buffer_texture bt[2];
    char why[128] = {0};

    memset(atlas, 0xab, sizeof(atlas));
    for (unsigned y = 0; y < H; ++y) {
        memset(atlas + y * pitch, 0, width);
        uint8_t *old = atlas + y * pitch + left;
        memcpy(old, mask[y], MASK_W);
        old[4] = old[10] = 0xff;  /* solid middle stroke and ramp */
        old[13] = old[14] = old[18] = old[19] = 0xff; /* filled counters */
    }
    memcpy(expected, atlas, sizeof(atlas));
    for (unsigned y = 0; y < H; ++y)
        memcpy(expected + y * pitch + left, mask[y], MASK_W);
    for (unsigned y = 0; y < 2; ++y)
        memcpy(expected + (corner[1] + y) * pitch + corner[0], patch[y], 2);

    for (unsigned i = 0; i < 2; ++i) {
        c.buffers[i] = (struct rwa_buffer){ .references = 1, .device = &c.dev, .res = &bo,
                                            .map = atlas, .size = pitch * H };
        c.res[i] = (struct pipe_resource){ .width0 = width, .height0 = H, .format = 1, .pixels = pixels[i] };
        c.textures[i] = (struct rwa_texture){ .references = 1, .device = &c.dev, .res = &c.res[i], .layers = 1,
                                              .pixels = pixels[i], .backing = &bt[i], .format_name = i ? "A8" : "R8",
                                              .shape.pixel_format = i ? 1u : 10u };
        bt[i] = (struct rwa_buffer_texture){ .next = c.dev.buffer_textures, .texture = &c.textures[i],
                                             .source = &c.buffers[i], .row_bytes = pitch, .refs = 1 };
        c.dev.buffer_textures = &bt[i];
        ++c.dev.buffer_textures_count;
        assert(buffer_texture_upload(&bt[i], why, sizeof(why)) == 0);
    }
    struct rwa_texture view = c.textures[1];
    view.storage_owner = &c.textures[1];
    view.backing = NULL;
    struct rwa_texture *dst = drained ? &view : &c.textures[1];
    g_downloads = g_uploads = 0;
    assert(rwa_texture_write(&c.textures[0], 0, 0, pos, size, mask, 0, why, sizeof(why)) == 0);
    assert(g_uploads == 1 && !g_downloads && bt[0].written);
    assert(rwa_texture_write(dst, 0, 0, corner, rect, patch, 1, why, sizeof(why)) != 0);
    assert(g_uploads == 1 && !g_downloads && bt[0].written);
    /* An unrelated direct import must not force a global drain. */
    uint8_t external[9] = {0};
    struct pipe_resource r = { .width0 = 3, .height0 = 3, .format = 1, .pixels = external };
    struct rwa_texture direct = { .device = &c.dev, .res = &r, .layers = 1, .imported = true };
    assert(rwa_texture_write(&direct, 0, 0, NULL, rect, patch, 3, why, sizeof(why)) == 0);
    assert(!g_downloads && bt[0].written && external[0] == patch[0][0]);
    if (drained) {
        rwa_buffer_textures_writeback(&c.dev);
        assert(!bt[0].written && c.textures[1].copy_retry);
        unsigned seq = c.textures[1].write_seq;
        refuse_map = true;
        assert(rwa_texture_write(dst, 0, 0, corner, rect, patch, 3, why, sizeof(why)) != 0);
        assert(!bt[1].written && c.textures[1].copy_retry && c.textures[1].write_seq == seq);
        assert(g_uploads == 2 && g_downloads == 1 && pixels[1][width + corner[0]] == 0);
        refuse_map = false;
    }
    assert(rwa_texture_write(dst, 0, 0, corner, rect, patch, 3, why, sizeof(why)) == 0);
    for (unsigned y = 0; y < H; ++y)
        assert(!memcmp(pixels[1] + y * width + left, mask[y], MASK_W));
    assert(g_uploads == 4 && g_downloads == 1 && !bt[0].written && bt[1].written);
    /* Repeated updates to the current writer do not need additional copies. */
    unsigned waits = mapped;
    for (unsigned i = 0; i < 32; ++i)
        assert(rwa_texture_write(dst, 0, 0, corner, rect, patch, 3, why, sizeof(why)) == 0);
    assert(g_uploads == 4 + 32 && g_downloads == 1 && mapped == waits);
    rwa_buffer_textures_writeback(&c.dev);
    assert(!memcmp(atlas, expected, sizeof(atlas)) && g_downloads == 2);
    assert(!c.dev.written_buffer_textures && mapped == unmapped);
    /* No map or alias upload is needed when replacing the entire stale copy. */
    assert(c.textures[0].copy_retry);
    refuse_map = true;
    assert(rwa_texture_write(&c.textures[0], 0, 0, NULL, NULL, atlas, pitch, why, sizeof(why)) == 0);
    refuse_map = false;
    assert(g_uploads == 5 + 32 && g_downloads == 2 && mapped == waits);
}
