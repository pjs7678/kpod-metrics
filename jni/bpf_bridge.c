#include "bpf_bridge.h"
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <linux/bpf.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stdint.h>
#include <linux/perf_event.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#define MAX_BPF_LINKS 32

struct rb_wrapper {
    struct ring_buffer *rb;
    uint8_t *buf;
    int event_size;
    int max_events;
    int count;
};

struct bpf_obj_wrapper {
    struct bpf_object *obj;
    struct bpf_link *links[MAX_BPF_LINKS];
    int link_count;
};

static void throw_bpf_exception(JNIEnv *env, const char *class_name, const char *fmt, ...) {
    char buf[512];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    jclass exc = (*env)->FindClass(env, class_name);
    if (exc) {
        (*env)->ThrowNew(env, exc, buf);
    }
}

static void throw_load_exception(JNIEnv *env, const char *msg) {
    throw_bpf_exception(env, "com/internal/kpodmetrics/bpf/BpfLoadException", "%s", msg);
}

static void throw_map_exception(JNIEnv *env, const char *msg) {
    throw_bpf_exception(env, "com/internal/kpodmetrics/bpf/BpfMapException", "%s", msg);
}

JNIEXPORT jlong JNICALL Java_com_internal_kpodmetrics_bpf_BpfBridge_nativeOpenObject(
    JNIEnv *env, jobject self, jstring path) {
    (void)self;
    const char *path_str = (*env)->GetStringUTFChars(env, path, NULL);
    if (!path_str) {
        throw_load_exception(env, "Failed to get path string");
        return 0;
    }
    struct bpf_object *obj = bpf_object__open(path_str);
    (*env)->ReleaseStringUTFChars(env, path, path_str);
    if (!obj) {
        char errmsg[256];
        snprintf(errmsg, sizeof(errmsg), "Failed to open BPF object: %s (errno=%d)",
                 strerror(errno), errno);
        throw_load_exception(env, errmsg);
        return 0;
    }
    struct bpf_obj_wrapper *wrapper = calloc(1, sizeof(*wrapper));
    if (!wrapper) {
        bpf_object__close(obj);
        throw_load_exception(env, "Failed to allocate BPF object wrapper");
        return 0;
    }
    wrapper->obj = obj;
    return (jlong)(uintptr_t)wrapper;
}

JNIEXPORT jint JNICALL Java_com_internal_kpodmetrics_bpf_BpfBridge_nativeLoadObject(
    JNIEnv *env, jobject self, jlong ptr) {
    (void)self;
    if (ptr == 0) {
        throw_load_exception(env, "Null BPF object pointer");
        return -1;
    }
    struct bpf_obj_wrapper *wrapper = (struct bpf_obj_wrapper *)(uintptr_t)ptr;
    int err = bpf_object__load(wrapper->obj);
    if (err) {
        char errmsg[256];
        snprintf(errmsg, sizeof(errmsg), "Failed to load BPF object: %s (errno=%d)",
                 strerror(-err), -err);
        throw_load_exception(env, errmsg);
        return err;
    }
    return 0;
}

JNIEXPORT jint JNICALL Java_com_internal_kpodmetrics_bpf_BpfBridge_nativeAttachAll(
    JNIEnv *env, jobject self, jlong ptr) {
    (void)self;
    if (ptr == 0) {
        throw_load_exception(env, "Null BPF object pointer");
        return -1;
    }
    struct bpf_obj_wrapper *wrapper = (struct bpf_obj_wrapper *)(uintptr_t)ptr;
    struct bpf_program *prog;
    bpf_object__for_each_program(prog, wrapper->obj) {
        if (wrapper->link_count >= MAX_BPF_LINKS) {
            throw_load_exception(env, "Too many BPF programs to attach (max 32)");
            return -1;
        }
        struct bpf_link *link = bpf_program__attach(prog);
        if (!link) {
            char errmsg[256];
            snprintf(errmsg, sizeof(errmsg), "Failed to attach program '%s': %s",
                     bpf_program__name(prog), strerror(errno));
            throw_load_exception(env, errmsg);
            return -1;
        }
        wrapper->links[wrapper->link_count++] = link;
    }
    return 0;
}

JNIEXPORT void JNICALL Java_com_internal_kpodmetrics_bpf_BpfBridge_nativeDestroyObject(
    JNIEnv *env, jobject self, jlong ptr) {
    (void)env; (void)self;
    if (ptr == 0) return;
    struct bpf_obj_wrapper *wrapper = (struct bpf_obj_wrapper *)(uintptr_t)ptr;
    for (int i = 0; i < wrapper->link_count; i++) {
        bpf_link__destroy(wrapper->links[i]);
    }
    bpf_object__close(wrapper->obj);
    free(wrapper);
}

JNIEXPORT jint JNICALL Java_com_internal_kpodmetrics_bpf_BpfBridge_nativeGetMapFd(
    JNIEnv *env, jobject self, jlong objPtr, jstring mapName) {
    (void)self;
    if (objPtr == 0) {
        throw_map_exception(env, "Null BPF object pointer");
        return -1;
    }
    const char *name_str = (*env)->GetStringUTFChars(env, mapName, NULL);
    if (!name_str) {
        throw_map_exception(env, "Failed to get map name string");
        return -1;
    }
    struct bpf_obj_wrapper *wrapper = (struct bpf_obj_wrapper *)(uintptr_t)objPtr;
    struct bpf_map *map = bpf_object__find_map_by_name(wrapper->obj, name_str);
    (*env)->ReleaseStringUTFChars(env, mapName, name_str);
    if (!map) {
        throw_map_exception(env, "Map not found");
        return -1;
    }
    return bpf_map__fd(map);
}

JNIEXPORT jbyteArray JNICALL Java_com_internal_kpodmetrics_bpf_BpfBridge_nativeMapLookup(
    JNIEnv *env, jobject self, jint mapFd, jbyteArray key, jint valueSize) {
    (void)self;
    jbyte *keyBuf = (*env)->GetByteArrayElements(env, key, NULL);
    if (!keyBuf) return NULL;
    void *valueBuf = malloc(valueSize);
    if (!valueBuf) {
        (*env)->ReleaseByteArrayElements(env, key, keyBuf, JNI_ABORT);
        throw_map_exception(env, "malloc failed for value buffer");
        return NULL;
    }
    int err = bpf_map_lookup_elem(mapFd, keyBuf, valueBuf);
    (*env)->ReleaseByteArrayElements(env, key, keyBuf, JNI_ABORT);
    if (err) {
        free(valueBuf);
        return NULL;
    }
    jbyteArray result = (*env)->NewByteArray(env, valueSize);
    if (result) {
        (*env)->SetByteArrayRegion(env, result, 0, valueSize, (jbyte *)valueBuf);
    }
    free(valueBuf);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_com_internal_kpodmetrics_bpf_BpfBridge_nativeMapGetNextKey(
    JNIEnv *env, jobject self, jint mapFd, jbyteArray key, jint keySize) {
    (void)self;
    void *nextKeyBuf = malloc(keySize);
    if (!nextKeyBuf) {
        throw_map_exception(env, "malloc failed for next key buffer");
        return NULL;
    }
    int err;
    if (key == NULL) {
        err = bpf_map_get_next_key(mapFd, NULL, nextKeyBuf);
    } else {
        jbyte *keyBuf = (*env)->GetByteArrayElements(env, key, NULL);
        if (!keyBuf) {
            free(nextKeyBuf);
            return NULL;
        }
        err = bpf_map_get_next_key(mapFd, keyBuf, nextKeyBuf);
        (*env)->ReleaseByteArrayElements(env, key, keyBuf, JNI_ABORT);
    }
    if (err) {
        free(nextKeyBuf);
        return NULL;
    }
    jbyteArray result = (*env)->NewByteArray(env, keySize);
    if (result) {
        (*env)->SetByteArrayRegion(env, result, 0, keySize, (jbyte *)nextKeyBuf);
    }
    free(nextKeyBuf);
    return result;
}

JNIEXPORT jint JNICALL Java_com_internal_kpodmetrics_bpf_BpfBridge_nativeGetNumPossibleCpus(
    JNIEnv *env, jobject self) {
    (void)env; (void)self;
    return libbpf_num_possible_cpus();
}

JNIEXPORT void JNICALL Java_com_internal_kpodmetrics_bpf_BpfBridge_nativeMapDelete(
    JNIEnv *env, jobject self, jint mapFd, jbyteArray key) {
    (void)self;
    jbyte *keyBuf = (*env)->GetByteArrayElements(env, key, NULL);
    if (!keyBuf) return;
    bpf_map_delete_elem(mapFd, keyBuf);
    (*env)->ReleaseByteArrayElements(env, key, keyBuf, JNI_ABORT);
}

JNIEXPORT void JNICALL Java_com_internal_kpodmetrics_bpf_BpfBridge_nativeMapUpdate(
    JNIEnv *env, jobject obj, jint mapFd, jbyteArray key, jbyteArray value, jlong flags) {
    (void)obj;
    jbyte *keyBuf = (*env)->GetByteArrayElements(env, key, NULL);
    jbyte *valBuf = (*env)->GetByteArrayElements(env, value, NULL);
    if (!keyBuf || !valBuf) {
        if (keyBuf) (*env)->ReleaseByteArrayElements(env, key, keyBuf, JNI_ABORT);
        if (valBuf) (*env)->ReleaseByteArrayElements(env, value, valBuf, JNI_ABORT);
        throw_map_exception(env, "Failed to get byte array elements");
        return;
    }
    int err = bpf_map_update_elem(mapFd, keyBuf, valBuf, (unsigned long long)flags);
    (*env)->ReleaseByteArrayElements(env, key, keyBuf, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, value, valBuf, JNI_ABORT);
    if (err) {
        char msg[128];
        snprintf(msg, sizeof(msg), "bpf_map_update_elem failed: %d", err);
        throw_map_exception(env, msg);
    }
}

/*
 * Batch lookup-and-delete: reads up to maxBatch entries from a BPF map,
 * copies keys and values into the caller-provided byte arrays, and deletes
 * the entries atomically.
 *
 * Returns: number of entries read (>= 0), or -1 on error, or -2 if batch
 * operations are not supported (caller should fall back to legacy path).
 */
/*
 * Drains up to maxBatch entries with BPF_MAP_LOOKUP_AND_DELETE_BATCH.
 *
 * Returns the number of entries copied (>= 0), -2 if batch ops are unsupported (caller falls
 * back to iterate+delete), or -errno on any other failure.
 *
 * out_batch must be a real buffer: for hash maps the kernel always writes the resume token
 * there, and a NULL out_batch makes every call fail with EFAULT. Passing NULL (as this function
 * once did) silently drained nothing, so every hash-map-based metric was empty. The kernel
 * returns ENOENT once the whole map has been walked; that is the normal end, not an error.
 */
JNIEXPORT jint JNICALL Java_com_internal_kpodmetrics_bpf_BpfBridge_nativeMapBatchLookupAndDelete(
    JNIEnv *env, jobject self,
    jint mapFd, jbyteArray keys, jbyteArray values,
    jint keySize, jint valueSize, jint maxBatch) {
    (void)self;
    if (keySize <= 0 || valueSize <= 0 || maxBatch <= 0) return -EINVAL;

    jbyte *keysBuf = (*env)->GetByteArrayElements(env, keys, NULL);
    if (!keysBuf) return -ENOMEM;
    jbyte *valuesBuf = (*env)->GetByteArrayElements(env, values, NULL);
    if (!valuesBuf) {
        (*env)->ReleaseByteArrayElements(env, keys, keysBuf, JNI_ABORT);
        return -ENOMEM;
    }

    DECLARE_LIBBPF_OPTS(bpf_map_batch_opts, opts,
        .elem_flags = 0,
        .flags = 0,
    );

    /* Resume token: opaque to userspace; 8 bytes covers every map type's token. */
    __u64 in_batch = 0, out_batch = 0;
    int first = 1;
    __u32 total = 0;
    int result = 0;

    while (total < (__u32)maxBatch) {
        __u32 n = (__u32)maxBatch - total;
        int err = bpf_map_lookup_and_delete_batch(mapFd,
            first ? NULL : &in_batch, &out_batch,
            keysBuf + (size_t)total * keySize, valuesBuf + (size_t)total * valueSize,
            &n, &opts);
        /* libbpf >= 1.0 returns -errno; n holds the entries processed, even with ENOENT. */
        if (err == 0 || err == -ENOENT) total += n;
        if (err == -ENOENT) break;            /* walked the whole map */
        if (err) {
            if (total == 0 && (err == -EINVAL || err == -ENOTSUP || err == -EOPNOTSUPP ||
                               err == -ENOSYS || err == -524 /* ENOTSUPP */)) {
                result = -2;
            } else if (total == 0) {
                result = err;
            }
            /* With entries already deleted and copied, return them rather than lose them. */
            break;
        }
        in_batch = out_batch;
        first = 0;
    }

    (*env)->ReleaseByteArrayElements(env, keys, keysBuf, 0);
    (*env)->ReleaseByteArrayElements(env, values, valuesBuf, 0);
    return result < 0 ? result : (jint)total;
}

static int perf_event_open_cpu(int cpu, int freq) {
    struct perf_event_attr attr = {
        .type = PERF_TYPE_SOFTWARE,
        .config = PERF_COUNT_SW_CPU_CLOCK,
        .sample_freq = freq,
        .freq = 1,
        .size = sizeof(attr),
    };
    return syscall(__NR_perf_event_open, &attr, -1 /* all pids */, cpu, -1, PERF_FLAG_FD_CLOEXEC);
}

JNIEXPORT jint JNICALL Java_com_internal_kpodmetrics_bpf_BpfBridge_nativePerfEventAttach(
    JNIEnv *env, jobject self, jlong ptr, jstring progName, jint sampleFreq) {
    (void)self;
    if (ptr == 0) {
        throw_load_exception(env, "Null BPF object pointer");
        return -1;
    }
    struct bpf_obj_wrapper *wrapper = (struct bpf_obj_wrapper *)(uintptr_t)ptr;
    const char *name_str = (*env)->GetStringUTFChars(env, progName, NULL);
    if (!name_str) {
        throw_load_exception(env, "Failed to get program name string");
        return -1;
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(wrapper->obj, name_str);
    (*env)->ReleaseStringUTFChars(env, progName, name_str);
    if (!prog) {
        throw_load_exception(env, "BPF program not found");
        return -1;
    }
    int prog_fd = bpf_program__fd(prog);
    if (prog_fd < 0) {
        throw_load_exception(env, "BPF program fd not available");
        return -1;
    }

    int num_cpus = libbpf_num_possible_cpus();
    int attached = 0;
    for (int cpu = 0; cpu < num_cpus; cpu++) {
        if (wrapper->link_count >= MAX_BPF_LINKS) break;
        int perf_fd = perf_event_open_cpu(cpu, sampleFreq);
        if (perf_fd < 0) continue; /* CPU may be offline */
        if (ioctl(perf_fd, PERF_EVENT_IOC_SET_BPF, prog_fd) != 0) {
            close(perf_fd);
            continue;
        }
        ioctl(perf_fd, PERF_EVENT_IOC_ENABLE, 0);
        /* Store as bpf_link via perf_event attach for cleanup */
        struct bpf_link *link = bpf_program__attach_perf_event(prog, perf_fd);
        if (link) {
            wrapper->links[wrapper->link_count++] = link;
            attached++;
        } else {
            close(perf_fd);
        }
    }
    return attached;
}

/*
 * Get aggregated BPF program stats (run_time_ns, run_cnt) for all programs
 * in an object. Returns a long array: [total_run_time_ns, total_run_cnt].
 * Requires kernel 5.1+ with bpf_stats_enabled for meaningful values.
 */
JNIEXPORT jlongArray JNICALL Java_com_internal_kpodmetrics_bpf_BpfBridge_nativeGetProgStats(
    JNIEnv *env, jobject self, jlong ptr) {
    (void)self;
    if (ptr == 0) {
        throw_load_exception(env, "Null BPF object pointer");
        return NULL;
    }
    struct bpf_obj_wrapper *wrapper = (struct bpf_obj_wrapper *)(uintptr_t)ptr;

    __u64 total_run_time = 0;
    __u64 total_run_cnt = 0;

    struct bpf_program *prog;
    bpf_object__for_each_program(prog, wrapper->obj) {
        int fd = bpf_program__fd(prog);
        if (fd < 0) continue;

        struct bpf_prog_info info = {};
        __u32 info_len = sizeof(info);
        if (bpf_obj_get_info_by_fd(fd, &info, &info_len) == 0) {
            total_run_time += info.run_time_ns;
            total_run_cnt += info.run_cnt;
        }
    }

    jlongArray result = (*env)->NewLongArray(env, 2);
    if (result) {
        jlong vals[2] = { (jlong)total_run_time, (jlong)total_run_cnt };
        (*env)->SetLongArrayRegion(env, result, 0, 2, vals);
    }
    return result;
}

static int rb_callback(void *ctx_ptr, void *data, size_t data_sz) {
    struct rb_wrapper *w = (struct rb_wrapper *)ctx_ptr;
    if (w->count >= w->max_events)
        return 1; /* stop */
    if ((int)data_sz > w->event_size)
        data_sz = w->event_size;
    memcpy(w->buf + (w->count * w->event_size), data, data_sz);
    w->count++;
    return 0;
}

JNIEXPORT jlong JNICALL Java_com_internal_kpodmetrics_bpf_BpfBridge_nativeRingBufNew(
    JNIEnv *env, jobject self, jint mapFd) {
    (void)self;
    struct rb_wrapper *w = calloc(1, sizeof(*w));
    if (!w) {
        throw_map_exception(env, "Failed to allocate ring buffer wrapper");
        return 0;
    }
    w->rb = ring_buffer__new(mapFd, rb_callback, w, NULL);
    if (!w->rb) {
        char errmsg[256];
        snprintf(errmsg, sizeof(errmsg), "ring_buffer__new failed: %s (errno=%d)",
                 strerror(errno), errno);
        free(w);
        throw_map_exception(env, errmsg);
        return 0;
    }
    return (jlong)(uintptr_t)w;
}

JNIEXPORT jbyteArray JNICALL Java_com_internal_kpodmetrics_bpf_BpfBridge_nativeRingBufPoll(
    JNIEnv *env, jobject self, jlong rbPtr, jint maxEvents, jint eventSize) {
    (void)self;
    if (rbPtr == 0) {
        throw_map_exception(env, "Null ring buffer pointer");
        return NULL;
    }
    struct rb_wrapper *w = (struct rb_wrapper *)(uintptr_t)rbPtr;

    uint8_t *buf = malloc((size_t)maxEvents * eventSize);
    if (!buf) {
        throw_map_exception(env, "Failed to allocate poll buffer");
        return NULL;
    }
    memset(buf, 0, (size_t)maxEvents * eventSize);

    w->buf = buf;
    w->event_size = eventSize;
    w->max_events = maxEvents;
    w->count = 0;

    ring_buffer__poll(w->rb, 0); /* non-blocking */

    int count = w->count;
    w->buf = NULL;

    if (count == 0) {
        free(buf);
        return NULL;
    }

    jbyteArray result = (*env)->NewByteArray(env, count * eventSize);
    if (result) {
        (*env)->SetByteArrayRegion(env, result, 0, count * eventSize, (jbyte *)buf);
    }
    free(buf);
    return result;
}

JNIEXPORT void JNICALL Java_com_internal_kpodmetrics_bpf_BpfBridge_nativeRingBufFree(
    JNIEnv *env, jobject self, jlong rbPtr) {
    (void)env; (void)self;
    if (rbPtr == 0) return;
    struct rb_wrapper *w = (struct rb_wrapper *)(uintptr_t)rbPtr;
    ring_buffer__free(w->rb);
    free(w);
}

/*
 * Occupancy of every map in a loaded object, one "name\ttype\tmax_entries\tcount" line per map.
 * count is -1 for map types without a meaningful entry count (arrays are always full; ring
 * buffers, perf arrays, .rodata/.bss have none). Hash maps are counted by walking keys here in C
 * (one syscall per key, no JNI round trips). BPF-side inc/dec counters cannot do this for LRU
 * maps: the kernel evicts silently and userspace drains with lookup+delete.
 */
JNIEXPORT jobjectArray JNICALL Java_com_internal_kpodmetrics_bpf_BpfBridge_nativeMapUsage(
    JNIEnv *env, jobject self, jlong objPtr) {
    (void)self;
    if (objPtr == 0) {
        throw_map_exception(env, "Null BPF object pointer");
        return NULL;
    }
    struct bpf_obj_wrapper *wrapper = (struct bpf_obj_wrapper *)(uintptr_t)objPtr;
    struct bpf_map *map;
    int n = 0;
    bpf_object__for_each_map(map, wrapper->obj) n++;

    jclass strCls = (*env)->FindClass(env, "java/lang/String");
    if (!strCls) return NULL;
    jobjectArray out = (*env)->NewObjectArray(env, n, strCls, NULL);
    if (!out) return NULL;

    int i = 0;
    bpf_object__for_each_map(map, wrapper->obj) {
        int fd = bpf_map__fd(map);
        enum bpf_map_type type = bpf_map__type(map);
        __u32 max = bpf_map__max_entries(map);
        __u32 ks = bpf_map__key_size(map);
        long count = -1;
        if (fd >= 0 && ks > 0 && ks <= 256 &&
            (type == BPF_MAP_TYPE_HASH || type == BPF_MAP_TYPE_LRU_HASH ||
             type == BPF_MAP_TYPE_PERCPU_HASH || type == BPF_MAP_TYPE_LRU_PERCPU_HASH)) {
            unsigned char cur[256], next[256];
            void *prev = NULL;
            count = 0;
            /* Concurrent deletes can restart the walk from the first key; cap at capacity. */
            while ((__u32)count < max && bpf_map_get_next_key(fd, prev, next) == 0) {
                memcpy(cur, next, ks);
                prev = cur;
                count++;
            }
        }
        char line[256];
        snprintf(line, sizeof(line), "%s\t%d\t%u\t%ld", bpf_map__name(map), (int)type, max, count);
        jstring s = (*env)->NewStringUTF(env, line);
        if (!s) return NULL;
        (*env)->SetObjectArrayElement(env, out, i++, s);
        (*env)->DeleteLocalRef(env, s);
        if (i >= n) break;
    }
    return out;
}
