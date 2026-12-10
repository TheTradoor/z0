//! The wallet checks headers from public nodes with the node's own difficulty rules, so a
//! one-day wallet must carry the node's one-day rules too.

#[test]
fn the_wallet_and_the_node_agree_on_the_one_day_build() {
    assert_eq!(z0_core::ONE_DAY, cfg!(feature = "one-day"));
    let v2 = z0_node::profile::rules::DIFFICULTY_RULES_V2_HEIGHT;
    assert_eq!(v2, if cfg!(feature = "one-day") { 1_200 } else { 0 });
}
