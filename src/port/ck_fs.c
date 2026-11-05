/*
 * ck_fs.c — littlefs backend on Zephyr flash_map for canokey-core.
 *
 * First-boot policy (v2, agreed): if the littlefs mount fails for ANY reason
 * — including v1 NVS residue at this flash offset — erase the whole partition
 * and format. There is deliberately no data migration from solo1/NVS.
 *
 * Also provides:
 *   - platform-config.h page hooks (512 B page stored as a littlefs file)
 *   - canokey-crypto random32()/random_buffer() via PSA TRNG (CC310)
 */
#include <zephyr/kernel.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/logging/log.h>
#include <psa/crypto.h>
#include <string.h>

#include <fs.h>          /* canokey-core: fs_format/fs_mount/read_file/write_file */
#include <lfs.h>
#include <platform-config.h>
#include <rand.h>

LOG_MODULE_REGISTER(ck_fs, LOG_LEVEL_INF);

#define CK_BLOCK_SIZE   4096
#define CK_RW_SIZE      4
#define CK_CACHE_SIZE   LFS_CACHE_SIZE   /* 512, from canokey fs.h */
#define CK_LOOKAHEAD    16
#define CFG_FILE        "kx-pcfg"

static const struct flash_area *g_fa;

static uint8_t g_read_buf[CK_CACHE_SIZE];
static uint8_t g_prog_buf[CK_CACHE_SIZE];
static uint8_t g_lookahead_buf[CK_LOOKAHEAD] __aligned(4);

static int ck_lfs_read(const struct lfs_config *c, lfs_block_t block,
                       lfs_off_t off, void *buffer, lfs_size_t size)
{
    ARG_UNUSED(c);
    return flash_area_read(g_fa, (off_t)block * CK_BLOCK_SIZE + off, buffer, size)
           ? LFS_ERR_IO : LFS_ERR_OK;
}

static int ck_lfs_prog(const struct lfs_config *c, lfs_block_t block,
                       lfs_off_t off, const void *buffer, lfs_size_t size)
{
    ARG_UNUSED(c);
    return flash_area_write(g_fa, (off_t)block * CK_BLOCK_SIZE + off, buffer, size)
           ? LFS_ERR_IO : LFS_ERR_OK;
}

static int ck_lfs_erase(const struct lfs_config *c, lfs_block_t block)
{
    ARG_UNUSED(c);
    return flash_area_erase(g_fa, (off_t)block * CK_BLOCK_SIZE, CK_BLOCK_SIZE)
           ? LFS_ERR_IO : LFS_ERR_OK;
}

static int ck_lfs_sync(const struct lfs_config *c)
{
    ARG_UNUSED(c);
    return LFS_ERR_OK;
}

static struct lfs_config g_lfs_cfg = {
    .read  = ck_lfs_read,
    .prog  = ck_lfs_prog,
    .erase = ck_lfs_erase,
    .sync  = ck_lfs_sync,
    .read_size = CK_RW_SIZE,
    .prog_size = CK_RW_SIZE,
    .block_size = CK_BLOCK_SIZE,
    .block_count = 0,            /* filled from partition size in ck_fs_init */
    .block_cycles = 100000,
    .cache_size = CK_CACHE_SIZE,
    .lookahead_size = CK_LOOKAHEAD,
    .read_buffer = g_read_buf,
    .prog_buffer = g_prog_buf,
    .lookahead_buffer = g_lookahead_buf,
};

int ck_fs_init(void)
{
    int rc = flash_area_open(FIXED_PARTITION_ID(storage_partition), &g_fa);
    if (rc) {
        LOG_ERR("flash_area_open: %d", rc);
        return rc;
    }
    g_lfs_cfg.block_count = g_fa->fa_size / CK_BLOCK_SIZE;

    rc = fs_mount(&g_lfs_cfg);
    if (rc) {
        LOG_WRN("littlefs mount failed (%d) — wiping partition (v1->v2 reset)", rc);
        rc = flash_area_erase(g_fa, 0, g_fa->fa_size);
        if (rc) {
            LOG_ERR("flash_area_erase: %d", rc);
            return rc;
        }
        rc = fs_format(&g_lfs_cfg);
        if (rc) {
            LOG_ERR("fs_format: %d", rc);
            return rc;
        }
        rc = fs_mount(&g_lfs_cfg);
    }
    if (rc == 0) {
        LOG_INF("littlefs mounted: %u x %u KiB blocks",
                (unsigned)g_lfs_cfg.block_count, CK_BLOCK_SIZE / 1024);
    } else {
        LOG_ERR("littlefs mount after format failed: %d", rc);
    }
    return rc;
}

/* ---- platform-config page (512 B) stored as a littlefs file ------------- */

int platform_config_page_read(size_t off, void *buf, size_t len)
{
    /* Absent file == erased page: canokey-core treats 0xFF-filled content as
     * uninitialized config (magic mismatch). */
    memset(buf, 0xFF, len);
    int rc = read_file(CFG_FILE, buf, (lfs_soff_t)off, (lfs_size_t)len);
    if (rc < 0 && rc != LFS_ERR_NOENT) {
        return -1;
    }
    return 0;
}

int platform_config_page_write(const void *page, size_t len)
{
    if (len != PLATFORM_CONFIG_PAGE_SIZE) {
        return -1;
    }
    return write_file(CFG_FILE, page, 0, (lfs_size_t)len, 1) < 0 ? -1 : 0;
}

/* ---- RNG: strong overrides of canokey-crypto weak defaults (CC310 TRNG) -- */

uint32_t random32(void)
{
    uint32_t v = 0;
    (void)psa_generate_random((uint8_t *)&v, sizeof(v));
    return v;
}

void random_buffer(uint8_t *buf, size_t size)
{
    (void)psa_generate_random(buf, size);
}
