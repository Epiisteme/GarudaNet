# RIOT adapter boundary

Enable `garudanet-core/riot` and bind GNRC radio, periph flash, hardware random,
and board key-isolation services to the safe core traits. Commit the new slot
before advancing the board monotonic counter, and never expose key bytes across
the protected-service boundary.
