fn rt(b: &[u8]) {
    let e = siros_set::b64u(b);
    let d = siros_set::b64u_decode(&e).expect("decode");
    assert_eq!(d, b, "len {} encodes to {:?} but decodes wrong", b.len(), e);
}
#[test]
fn roundtrip_all_boundaries() {
    for i in 0..130 {
        let v: Vec<u8> = (0..i).map(|j| j as u8).collect();
        rt(&v);
    }
}
