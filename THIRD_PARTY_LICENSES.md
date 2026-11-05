# Third-party licenses

| Component | License | Source |
|---|---|---|
| canokey-core | Apache-2.0 | https://github.com/canokeys/canokey-core |
| canokey-crypto | Apache-2.0 | https://github.com/canokeys/canokey-crypto |
| littlefs | BSD-3-Clause | https://github.com/littlefs-project/littlefs |
| tinycbor | MIT | https://github.com/intel/tinycbor |
| Zephyr / nRF Connect SDK | Apache-2.0 | https://github.com/nrfconnect/sdk-nrf |
| CTAP2 test tool | Apache-2.0 | https://github.com/google/CTAP2-test-tool |

KeyNex reimplements canokey-core's USB shim layer for Zephyr USBD_NEXT and
provides its own platform port. KeyNex modifications live under `src/port/`
and are marked in-file where upstream code is adapted.
