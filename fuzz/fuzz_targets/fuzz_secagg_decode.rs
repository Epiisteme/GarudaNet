#![no_main]

//! Decoders for every secure-aggregation and mask-key wire object. Each
//! decoder must reject or accept arbitrary bytes without panicking, and a
//! decoded object must survive an encode/decode round trip unchanged.

use garudanet::{
    aggregation::{RosterEcho, ShareDeal, ShareDelivery, SurvivorRoster, UnmaskRelease},
    mask_keys::{MaskKeyAdvert, MaskKeyBundle, MaskKeyConfirm, MaskKeyDelivery},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(deal) = ShareDeal::decode(data) {
        let wire = deal.encode().expect("decoded deal re-encodes");
        assert_eq!(ShareDeal::decode(&wire).expect("canonical deal decodes"), deal);
        let _ = deal.validate(&deal.share_commitments.keys().copied().collect());
    }
    if let Ok(delivery) = ShareDelivery::decode(data) {
        assert_eq!(delivery.encode().expect("delivery re-encodes"), data);
    }
    if let Ok(release) = UnmaskRelease::decode(data) {
        let wire = release.encode().expect("decoded release re-encodes");
        let again = UnmaskRelease::decode(&wire).expect("canonical release decodes");
        assert_eq!(again, release);
        // The wire format can never carry both secrets of one dealer.
        assert!(
            release
                .self_mask_shares
                .keys()
                .all(|dealer| !release.recovery_shares.contains_key(dealer))
        );
    }
    if let Ok(echo) = RosterEcho::decode(data) {
        assert_eq!(echo.encode().as_slice(), data);
    }
    if let Ok(roster) = SurvivorRoster::decode(data) {
        assert_eq!(roster.encode().expect("roster re-encodes"), data);
        let _ = roster.validate();
        let _ = roster.digest();
    }
    if let Ok(advert) = MaskKeyAdvert::decode(data) {
        assert_eq!(advert.encode().expect("advert re-encodes"), data);
    }
    if let Ok(bundle) = MaskKeyBundle::decode(data) {
        assert_eq!(bundle.encode().expect("bundle re-encodes"), data);
        let _ = bundle.deliveries();
    }
    if let Ok(delivery) = MaskKeyDelivery::decode(data) {
        assert_eq!(delivery.encode().expect("mask-key delivery re-encodes"), data);
    }
    if let Ok(confirm) = MaskKeyConfirm::decode(data) {
        assert_eq!(confirm.encode().as_slice(), data);
    }
});
