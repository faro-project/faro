/* For the rig's xdg-desktop-portal-wlr (sway.sh, part `portal`). Version 0.7.1
 * shares a screen only if the compositor also names a format for pictures in
 * the graphics card's memory, though it can hand over ordinary memory. The
 * rig has no graphics card, so its sway names none: this names one, and the
 * portal goes on with ordinary memory. Loaded into it with LD_PRELOAD. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <string.h>

typedef void (*fn)(void);
/* As in wlr-screencopy-unstable-v1: buffer, flags, ready, failed, damage,
 * linux_dmabuf, buffer_done. */
static fn theirs[7], ours[7];
static uint32_t width, height;

static void buffer(void *data, void *frame, uint32_t format, uint32_t w, uint32_t h, uint32_t stride) {
    width = w, height = h;
    ((void (*)(void *, void *, uint32_t, uint32_t, uint32_t, uint32_t))theirs[0])(data, frame, format, w, h, stride);
}

static void buffer_done(void *data, void *frame) {
    ((void (*)(void *, void *, uint32_t, uint32_t, uint32_t))theirs[5])(data, frame, 0x34325258 /* XR24 */, width, height);
    ((void (*)(void *, void *))theirs[6])(data, frame);
}

int wl_proxy_add_listener(void *proxy, fn *listener, void *data) {
    int (*add)(void *, fn *, void *) = dlsym(RTLD_NEXT, "wl_proxy_add_listener");
    const char *(*class)(void *) = dlsym(RTLD_NEXT, "wl_proxy_get_class");
    if (strcmp(class(proxy), "zwlr_screencopy_frame_v1") == 0) {
        memcpy(theirs, listener, sizeof theirs);
        memcpy(ours, listener, sizeof ours);
        ours[0] = (fn)buffer, ours[6] = (fn)buffer_done;
        listener = ours;
    }
    return add(proxy, listener, data);
}
