# Zephyr adapter boundary

Enable `garudanet-core/zephyr` and implement its safe platform traits in the
Zephyr application. Keep C FFI, interrupt handlers, DMA buffers, PSA calls, and
MCUboot confirmation outside the unsafe-free protocol crate. Do not mark an A/B
slot committed until flash verification and `fsync`-equivalent completion.
