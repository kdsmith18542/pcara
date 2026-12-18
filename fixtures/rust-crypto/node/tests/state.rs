// Test code is not reported, even when it unwraps peer-like input.
#[test]
fn frame_round_trip() {
    let frame = [1u8, 0, 0, 0, 4];
    let header = node::net::handler::handle_frame(&frame, 16);
    assert_eq!(header.length, 4);
    let balance: u64 = 10;
    assert_eq!(balance + 1, 11);
}
