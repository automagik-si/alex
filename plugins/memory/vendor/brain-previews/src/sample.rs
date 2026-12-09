/// Match printableSample's slice-first replacement on raw UTF-16 units.
pub fn printable_sample(value: &[u16]) -> Vec<u16> {
    value
        .iter()
        .take(200)
        .map(|&unit| {
            if unit < 0x20
                || (0x7f..=0x9f).contains(&unit)
                || (0x202a..=0x202e).contains(&unit)
                || (0x2066..=0x2069).contains(&unit)
            {
                0x3f
            } else {
                unit
            }
        })
        .collect()
}
