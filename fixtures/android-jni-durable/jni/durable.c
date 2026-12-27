/* x86_64 native durable record for fixtures/android-jni-durable.
 * Record: exactly "AC_DURABLE_V1 <package> <generation>\n", generation 1..255.
 * read() packs (state << 16) | (generation << 8) | (FNV-1a-32(record) & 0xff),
 * state 0 none, 1 ok, 2 bad. */
#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_RECORD 128
#define MAX_GENERATION 255
#define BAD (2 << 16)

static uint32_t fnv1a(const unsigned char *p, size_t n) {
    uint32_t h = 0x811c9dc5u;
    for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 0x01000193u; }
    return h;
}

static int content(char *out, size_t cap, const char *pkg, int generation) {
    int n = snprintf(out, cap, "AC_DURABLE_V1 %s %d\n", pkg, generation);
    return n > 0 && (size_t)n < cap ? n : -1;
}

static jint evaluate_at(int dir, const char *pkg) {
    char want[MAX_RECORD + 1];
    unsigned char got[MAX_RECORD + 1];
    int fd = openat(dir, "record", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return errno == ENOENT ? 0 : BAD;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1) {
        close(fd);
        return BAD;
    }
    size_t total = 0;
    while (total < sizeof got) {
        ssize_t n = read(fd, got + total, sizeof got - total);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { close(fd); return BAD; }
        if (n == 0) break;
        total += (size_t)n;
    }
    if (close(fd) || total == 0 || total > MAX_RECORD) return BAD;
    int generation = 0;
    const char *prefix = "AC_DURABLE_V1 ";
    size_t pl = strlen(prefix), kl = strlen(pkg);
    if (total < pl + kl + 3 || memcmp(got, prefix, pl) || memcmp(got + pl, pkg, kl) || got[pl + kl] != ' ') return BAD;
    for (size_t i = pl + kl + 1; i < total - 1 && generation <= MAX_GENERATION; i++) {
        if (got[i] < '0' || got[i] > '9') return BAD;
        generation = generation * 10 + (got[i] - '0');
    }
    if (generation < 1 || generation > MAX_GENERATION) return BAD;
    int n = content(want, sizeof want, pkg, generation);
    if (n < 0 || (size_t)n != total || memcmp(want, got, total)) return BAD;
    return (1 << 16) | (generation << 8) | (jint)(fnv1a(got, total) & 0xff);
}

static jint evaluate(const char *dir, const char *pkg) {
    int d = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (d < 0) return errno == ENOENT ? 0 : BAD;
    struct stat st;
    jint result = BAD;
    if (fstatat(d, "record.tmp", &st, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT) {
        result = evaluate_at(d, pkg);
        // Only a missing directory denotes a fresh installation.
        if (result == 0) result = BAD;
    }
    return close(d) ? BAD : result;
}

static int write_all(int fd, const char *p, size_t n) {
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0 && errno == EINTR) continue;
        if (w < 0) return -1;
        if (w == 0) { errno = EIO; return -1; }
        p += w; n -= (size_t)w;
    }
    return 0;
}

static jint store_at(int d, const char *pkg, int generation, const char *body, size_t size) {
    // Only the creator may use this temporary name. Recheck the predecessor
    // here because the activity's earlier read may already be stale.
    int fd = openat(d, "record.tmp", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return -errno;
    jint previous = evaluate_at(d, pkg);
    int result = 0;
    if (previous == BAD || generation != ((previous >> 8) & 0xff) + 1) {
        result = -EINVAL;
    } else if (write_all(fd, body, size) || fsync(fd)) {
        result = -errno;
    }
    if (close(fd) && !result) result = -errno;
    if (!result && renameat(d, "record.tmp", d, "record")) result = -errno;
    if (result) {
        unlinkat(d, "record.tmp", 0);
        return result;
    }
    return fsync(d) ? -errno : 0;
}

static jint store(const char *dir, const char *pkg, int generation) {
    char body[MAX_RECORD + 1];
    if (generation < 1 || generation > MAX_GENERATION) return -EINVAL;
    int n = content(body, sizeof body, pkg, generation);
    if (n < 0) return -ENAMETOOLONG;
    if (generation == 1 && mkdir(dir, 0700)) return -errno;
    int d = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (d < 0) return -errno;
    jint result = store_at(d, pkg, generation, body, (size_t)n);
    if (close(d) && !result) return -errno;
    return result;
}

JNIEXPORT jint JNICALL Java_com_agentscloud_jnidurable_Native_read(JNIEnv *env, jclass cls, jstring dir, jstring pkg) {
    (void)cls;
    const char *d = (*env)->GetStringUTFChars(env, dir, NULL);
    const char *p = (*env)->GetStringUTFChars(env, pkg, NULL);
    jint r = d && p ? evaluate(d, p) : BAD;
    if (d) (*env)->ReleaseStringUTFChars(env, dir, d);
    if (p) (*env)->ReleaseStringUTFChars(env, pkg, p);
    return r;
}

JNIEXPORT jint JNICALL Java_com_agentscloud_jnidurable_Native_write(JNIEnv *env, jclass cls, jstring dir, jstring pkg, jint generation) {
    (void)cls;
    const char *d = (*env)->GetStringUTFChars(env, dir, NULL);
    const char *p = (*env)->GetStringUTFChars(env, pkg, NULL);
    jint r = d && p ? store(d, p, generation) : -EINVAL;
    if (d) (*env)->ReleaseStringUTFChars(env, dir, d);
    if (p) (*env)->ReleaseStringUTFChars(env, pkg, p);
    return r;
}
