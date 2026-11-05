/*
 * ck_admin_vendor.c — strong override of canokey-core's weak
 * admin_vendor_version() stub so the admin applet's READ_VERSION (INS 0x31,
 * P1 0x00) reports the KeyNex firmware version string (e.g. "v2.0.2")
 * instead of an empty response.
 *
 * Must be compiled into the `app` target rather than the canokey_core
 * archive: only then does this strong symbol win over the archive's weak
 * default at link time — the same linkage rule ck_crypto.c relies on (see
 * the note in CMakeLists.txt / lib/canokey/CMakeLists.txt).
 *
 * Response format mirrors admin_read_core_commit(): the raw version bytes,
 * truncated to the APDU buffer / Le, with LL set to the length.
 */
#include <string.h>

#include <admin.h>  /* admin_vendor_version prototype, CAPDU/RAPDU */
#include <apdu.h>   /* RDATA / LL / LE macros */
#include <common.h> /* APDU_BUFFER_SIZE */

#include "../version.h" /* KEYNEX_VERSION_STRING */

int admin_vendor_version(const CAPDU *capdu, RAPDU *rapdu) {
  size_t len = sizeof(KEYNEX_VERSION_STRING) - 1;
  if (len > APDU_BUFFER_SIZE) len = APDU_BUFFER_SIZE;
  if (len > LE) len = LE;
  memcpy(RDATA, KEYNEX_VERSION_STRING, len);
  LL = len;
  return 0;
}
