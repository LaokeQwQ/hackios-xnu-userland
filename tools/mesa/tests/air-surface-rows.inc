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
        struct rwa_device dev = {0};
        struct pipe_resource r = { .width0 = w, .height0 = h, .format = bpp };
        struct rwa_texture t = { .references = 1, .device = &dev, .res = &r, .pixels = pixels };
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
