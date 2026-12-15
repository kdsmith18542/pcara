extern "C" {
    fn pcara_add(a: i32, b: i32) -> i32;
}

pub fn add(a: i32, b: i32) -> i32 {
    unsafe { pcara_add(a, b) }
}
