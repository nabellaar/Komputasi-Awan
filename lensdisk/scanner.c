/*
 * disklens-scan — Fast multi-threaded macOS APFS directory scanner
 * Uses getattrlistbulk(2) to read name, type, allocated size, mtime,
 * link count, and file ID in bulk syscalls without per-file stat(2).
 *
 * Usage: disklens-scan <root_path> <output_json_path>
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/vnode.h>
#include <unistd.h>

#define BULK_BUF_SIZE (64 * 1024)
#define NUM_WORKERS 12
#define SEED_MAX_DEPTH 3

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} StrBuf;

static void sb_init(StrBuf *sb, size_t init_cap) {
    sb->data = (char *)malloc(init_cap);
    sb->len = 0;
    sb->cap = init_cap;
}

static void sb_ensure(StrBuf *sb, size_t extra) {
    if (sb->len + extra <= sb->cap) return;
    size_t new_cap = sb->cap * 2;
    while (new_cap < sb->len + extra) new_cap *= 2;
    char *p = (char *)realloc(sb->data, new_cap);
    if (!p) { perror("realloc"); exit(1); }
    sb->data = p;
    sb->cap = new_cap;
}

static void sb_append_raw(StrBuf *sb, const char *s, size_t n) {
    sb_ensure(sb, n);
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
}

static void sb_append_json_str(StrBuf *sb, const char *s) {
    sb_ensure(sb, strlen(s) * 2 + 4);
    sb->data[sb->len++] = '"';
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        if (c == '"' || c == '\\') {
            sb->data[sb->len++] = '\\';
            sb->data[sb->len++] = (char)c;
        } else if (c < 0x20) {
            int n = snprintf(sb->data + sb->len, 7, "\\u%04x", c);
            sb->len += (size_t)n;
        } else {
            sb->data[sb->len++] = (char)c;
        }
    }
    sb->data[sb->len++] = '"';
}

/* Open-addressing hash set for hardlink fileID deduplication */
typedef struct {
    uint64_t *keys;
    size_t cap;
    size_t count;
    pthread_mutex_t lock;
} InodeSet;

static void inodeset_init(InodeSet *set, size_t cap) {
    set->cap = cap;
    set->count = 0;
    set->keys = (uint64_t *)calloc(cap, sizeof(uint64_t));
    pthread_mutex_init(&set->lock, NULL);
}

static int inodeset_seen_or_insert(InodeSet *set, uint64_t id) {
    if (id == 0) return 0;
    pthread_mutex_lock(&set->lock);
    if (set->count * 2 >= set->cap) {
        size_t new_cap = set->cap * 2;
        uint64_t *new_keys = (uint64_t *)calloc(new_cap, sizeof(uint64_t));
        for (size_t i = 0; i < set->cap; i++) {
            uint64_t k = set->keys[i];
            if (k != 0) {
                size_t idx = (k * 11400714819323198485ULL) & (new_cap - 1);
                while (new_keys[idx] != 0) idx = (idx + 1) & (new_cap - 1);
                new_keys[idx] = k;
            }
        }
        free(set->keys);
        set->keys = new_keys;
        set->cap = new_cap;
    }
    size_t mask = set->cap - 1;
    size_t idx = (id * 11400714819323198485ULL) & mask;
    while (set->keys[idx] != 0) {
        if (set->keys[idx] == id) {
            pthread_mutex_unlock(&set->lock);
            return 1;
        }
        idx = (idx + 1) & mask;
    }
    set->keys[idx] = id;
    set->count++;
    pthread_mutex_unlock(&set->lock);
    return 0;
}

typedef struct {
    char *path;
    int depth;
} DirTask;

typedef struct {
    DirTask *items;
    size_t len;
    size_t cap;
    size_t next_idx;
    pthread_mutex_t lock;
} TaskQueue;

static void tq_push(TaskQueue *q, const char *path, int depth) {
    if (q->len == q->cap) {
        q->cap = q->cap ? q->cap * 2 : 256;
        q->items = (DirTask *)realloc(q->items, q->cap * sizeof(DirTask));
    }
    q->items[q->len].path = strdup(path);
    q->items[q->len].depth = depth;
    q->len++;
}

static int is_skip_root_dir(const char *path) {
    return strcmp(path, "/dev") == 0 ||
           strcmp(path, "/net") == 0 ||
           strcmp(path, "/home") == 0 ||
           strcmp(path, "/Volumes") == 0 ||
           strcmp(path, "/System/Volumes") == 0;
}

typedef struct {
    int is_fs_root;
    size_t prefix_len;
    TaskQueue *work_queue;
    InodeSet *inodes;
    StrBuf out;
    uint64_t dir_count;
    uint64_t skipped;
    uint64_t file_count;
} WorkerCtx;

static void scan_one_dir(
    const char *dir_path,
    int depth,
    int seed_mode,
    TaskQueue *local_stack,
    TaskQueue *seed_out,
    WorkerCtx *ctx,
    char *bulk_buf,
    struct attrlist *alist
) {
    int fd = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        ctx->skipped++;
        return;
    }

    char full_path[PATH_MAX];
    size_t dir_len = strlen(dir_path);
    int dir_has_slash = (dir_len == 1 && dir_path[0] == '/');

    for (;;) {
        int count = getattrlistbulk(fd, alist, bulk_buf, BULK_BUF_SIZE, 0);
        if (count < 0) {
            ctx->skipped++;
            break;
        }
        if (count == 0) break;

        char *cursor = bulk_buf;
        for (int i = 0; i < count; i++) {
            uint32_t entry_len = *(uint32_t *)cursor;
            char *rec = cursor + sizeof(uint32_t);
            cursor += entry_len;

            attribute_set_t returned = *(attribute_set_t *)rec;
            rec += sizeof(attribute_set_t);

            uint32_t err = 0;
            if (returned.commonattr & ATTR_CMN_ERROR) {
                err = *(uint32_t *)rec;
                rec += sizeof(uint32_t);
            }
            if (err != 0) {
                ctx->skipped++;
                continue;
            }

            const char *name = NULL;
            if (returned.commonattr & ATTR_CMN_NAME) {
                attrreference_t *ref = (attrreference_t *)rec;
                name = rec + ref->attr_dataoffset;
                rec += sizeof(attrreference_t);
            }
            if (!name) continue;

            fsobj_type_t objtype = VNON;
            if (returned.commonattr & ATTR_CMN_OBJTYPE) {
                objtype = *(fsobj_type_t *)rec;
                rec += sizeof(fsobj_type_t);
            }

            struct timespec mtime = {0, 0};
            if (returned.commonattr & ATTR_CMN_MODTIME) {
                mtime = *(struct timespec *)rec;
                rec += sizeof(struct timespec);
            }

            uint64_t fileid = 0;
            if (returned.commonattr & ATTR_CMN_FILEID) {
                fileid = *(uint64_t *)rec;
                rec += sizeof(uint64_t);
            }

            uint32_t linkcount = 1;
            if (returned.fileattr & ATTR_FILE_LINKCOUNT) {
                linkcount = *(uint32_t *)rec;
                rec += sizeof(uint32_t);
            }

            off_t alloc_size = 0;
            if (returned.fileattr & ATTR_FILE_ALLOCSIZE) {
                alloc_size = *(off_t *)rec;
                rec += sizeof(off_t);
            }

            if (objtype == VLNK) continue;

            size_t name_len = strlen(name);
            if (dir_len + name_len + 2 >= PATH_MAX) continue;
            memcpy(full_path, dir_path, dir_len);
            if (!dir_has_slash) {
                full_path[dir_len] = '/';
                memcpy(full_path + dir_len + 1, name, name_len + 1);
            } else {
                memcpy(full_path + dir_len, name, name_len + 1);
            }

            if (objtype == VDIR) {
                if (ctx->is_fs_root && is_skip_root_dir(full_path)) continue;
                if (strcmp(full_path, "/System/Volumes") == 0) continue;
                ctx->dir_count++;
                if (seed_mode && depth >= SEED_MAX_DEPTH) {
                    tq_push(seed_out, full_path, depth + 1);
                } else {
                    tq_push(local_stack, full_path, depth + 1);
                }
            } else if (objtype == VREG) {
                uint64_t final_size = alloc_size > 0 ? (uint64_t)alloc_size : 0;
                if (linkcount > 1 && inodeset_seen_or_insert(ctx->inodes, fileid)) {
                    final_size = 0;
                }
                const char *rel = full_path + ctx->prefix_len;
                int64_t mtime_ms = (int64_t)mtime.tv_sec * 1000LL + (int64_t)(mtime.tv_nsec / 1000000LL);

                if (ctx->file_count > 0) sb_append_raw(&ctx->out, ",", 1);
                sb_append_raw(&ctx->out, "[", 1);
                sb_append_json_str(&ctx->out, rel);
                char num_buf[64];
                int n = snprintf(num_buf, sizeof(num_buf), ",%llu,%lld]",
                                 (unsigned long long)final_size, (long long)mtime_ms);
                sb_append_raw(&ctx->out, num_buf, (size_t)n);
                ctx->file_count++;
            }
        }
    }

    close(fd);
}

static void init_attrlist(struct attrlist *alist) {
    memset(alist, 0, sizeof(*alist));
    alist->bitmapcount = ATTR_BIT_MAP_COUNT;
    alist->commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_ERROR |
                        ATTR_CMN_OBJTYPE | ATTR_CMN_MODTIME | ATTR_CMN_FILEID;
    alist->fileattr = ATTR_FILE_LINKCOUNT | ATTR_FILE_ALLOCSIZE;
}

static void *worker_thread(void *arg) {
    WorkerCtx *ctx = (WorkerCtx *)arg;
    char *bulk_buf = (char *)malloc(BULK_BUF_SIZE);
    struct attrlist alist;
    init_attrlist(&alist);
    TaskQueue local_stack = {0};

    for (;;) {
        char *start_dir = NULL;
        int start_depth = 0;
        pthread_mutex_lock(&ctx->work_queue->lock);
        if (ctx->work_queue->next_idx < ctx->work_queue->len) {
            DirTask *t = &ctx->work_queue->items[ctx->work_queue->next_idx++];
            start_dir = t->path;
            start_depth = t->depth;
        }
        pthread_mutex_unlock(&ctx->work_queue->lock);

        if (!start_dir) break;
        tq_push(&local_stack, start_dir, start_depth);

        while (local_stack.len > 0) {
            DirTask cur = local_stack.items[--local_stack.len];
            scan_one_dir(cur.path, cur.depth, 0, &local_stack, NULL, ctx, bulk_buf, &alist);
            free(cur.path);
        }
    }

    free(local_stack.items);
    free(bulk_buf);
    return NULL;
}

static double now_sec(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (double)tv.tv_sec + (double)tv.tv_usec / 1e6;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <root_path> <output_json_path>\n", argv[0]);
        return 1;
    }

    double t0 = now_sec();
    char resolved[PATH_MAX];
    if (!realpath(argv[1], resolved)) {
        perror("realpath");
        return 1;
    }

    size_t rlen = strlen(resolved);
    int is_fs_root = (rlen == 1 && resolved[0] == '/');
    size_t prefix_len = is_fs_root ? 1 : rlen + 1;

    const char *base_name = is_fs_root ? "Macintosh HD" : strrchr(resolved, '/');
    if (!is_fs_root) base_name = base_name ? base_name + 1 : resolved;

    InodeSet inodes;
    inodeset_init(&inodes, 1 << 16);

    TaskQueue seed_stack = {0};
    TaskQueue work_queue = {0};
    pthread_mutex_init(&work_queue.lock, NULL);

    WorkerCtx seed_ctx = {0};
    seed_ctx.is_fs_root = is_fs_root;
    seed_ctx.prefix_len = prefix_len;
    seed_ctx.inodes = &inodes;
    sb_init(&seed_ctx.out, 1 << 18);

    char *bulk_buf = (char *)malloc(BULK_BUF_SIZE);
    struct attrlist alist;
    init_attrlist(&alist);

    tq_push(&seed_stack, resolved, 0);
    while (seed_stack.len > 0) {
        DirTask cur = seed_stack.items[--seed_stack.len];
        scan_one_dir(cur.path, cur.depth, 1, &seed_stack, &work_queue, &seed_ctx, bulk_buf, &alist);
        free(cur.path);
    }
    free(seed_stack.items);
    free(bulk_buf);

    WorkerCtx workers[NUM_WORKERS];
    pthread_t tids[NUM_WORKERS];
    int active_workers = work_queue.len > 0 ? NUM_WORKERS : 0;

    for (int i = 0; i < active_workers; i++) {
        memset(&workers[i], 0, sizeof(WorkerCtx));
        workers[i].is_fs_root = is_fs_root;
        workers[i].prefix_len = prefix_len;
        workers[i].work_queue = &work_queue;
        workers[i].inodes = &inodes;
        sb_init(&workers[i].out, 1 << 20);
        pthread_create(&tids[i], NULL, worker_thread, &workers[i]);
    }

    uint64_t total_dirs = seed_ctx.dir_count;
    uint64_t total_skipped = seed_ctx.skipped;
    for (int i = 0; i < active_workers; i++) {
        pthread_join(tids[i], NULL);
        total_dirs += workers[i].dir_count;
        total_skipped += workers[i].skipped;
    }

    double elapsed = now_sec() - t0;
    if (elapsed < 0.01) elapsed = 0.01;

    FILE *fp = fopen(argv[2], "wb");
    if (!fp) {
        perror("fopen output");
        return 1;
    }

    StrBuf hdr;
    sb_init(&hdr, 1024);
    sb_append_raw(&hdr, "{\"rootPath\":", 12);
    sb_append_json_str(&hdr, resolved);
    sb_append_raw(&hdr, ",\"rootName\":", 12);
    sb_append_json_str(&hdr, base_name);
    char meta_buf[256];
    int mn = snprintf(meta_buf, sizeof(meta_buf),
                      ",\"dirCount\":%llu,\"skipped\":%llu,\"elapsed\":%.3f,\"cachedAt\":%lld,\"native\":true,\"files\":[",
                      (unsigned long long)total_dirs,
                      (unsigned long long)total_skipped,
                      elapsed,
                      (long long)(now_sec() * 1000.0));
    sb_append_raw(&hdr, meta_buf, (size_t)mn);
    fwrite(hdr.data, 1, hdr.len, fp);
    free(hdr.data);

    int wrote_any = 0;
    if (seed_ctx.out.len > 0) {
        fwrite(seed_ctx.out.data, 1, seed_ctx.out.len, fp);
        wrote_any = 1;
    }
    free(seed_ctx.out.data);

    for (int i = 0; i < active_workers; i++) {
        if (workers[i].out.len > 0) {
            if (wrote_any) fwrite(",", 1, 1, fp);
            fwrite(workers[i].out.data, 1, workers[i].out.len, fp);
            wrote_any = 1;
        }
        free(workers[i].out.data);
    }

    fwrite("]}", 1, 2, fp);
    fclose(fp);

    for (size_t i = 0; i < work_queue.len; i++) free(work_queue.items[i].path);
    free(work_queue.items);
    free(inodes.keys);

    return 0;
}
