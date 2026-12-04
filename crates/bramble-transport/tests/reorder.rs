use bramble_transport::reorder::{ReorderingWindow, REORDERING_WINDOW_SIZE};
use bramble_transport::Error;

fn empty() -> [u8; REORDERING_WINDOW_SIZE / 8] {
    [0u8; REORDERING_WINDOW_SIZE / 8]
}

#[test]
fn bitmap_round_trips() {
    for seed in 0u16..1000 {
        let mut bitmap = [0u8; 4];
        for (i, byte) in bitmap.iter_mut().enumerate() {
            *byte = (seed as u8).wrapping_mul(31).wrapping_add(i as u8);
        }
        let window = ReorderingWindow::new(0, bitmap).unwrap();
        assert_eq!(window.bitmap(), bitmap);
    }
}

#[test]
fn slides_when_first_element_is_seen() {
    let mut window = ReorderingWindow::new(0, empty()).unwrap();
    let change = window.set_seen(0).unwrap();
    assert_eq!(window.base(), 1);
    assert_eq!(change.added, vec![REORDERING_WINDOW_SIZE as u64]);
    assert_eq!(change.removed, vec![0]);
    assert_eq!(window.bitmap(), empty());
}

#[test]
fn does_not_slide_when_below_midpoint_is_seen() {
    let mut window = ReorderingWindow::new(0, empty()).unwrap();
    let change = window.set_seen(1).unwrap();
    assert_eq!(window.base(), 0);
    assert!(change.added.is_empty());
    assert_eq!(change.removed, vec![1]);
    assert_eq!(window.bitmap()[0], 0x40);
}

#[test]
fn slides_when_at_or_above_midpoint_is_seen() {
    let mut window = ReorderingWindow::new(0, empty()).unwrap();
    let above_midpoint = (REORDERING_WINDOW_SIZE / 2) as u64;
    let change = window.set_seen(above_midpoint).unwrap();
    assert_eq!(window.base(), 1);
    assert_eq!(change.added, vec![REORDERING_WINDOW_SIZE as u64]);
    assert_eq!(change.removed, vec![0, above_midpoint]);
    assert_eq!(window.bitmap()[1], 0x01);
}

#[test]
fn slides_until_lowest_element_is_unseen() {
    let mut window = ReorderingWindow::new(0, empty()).unwrap();
    window.set_seen(1).unwrap();
    let change = window.set_seen(0).unwrap();
    assert_eq!(window.base(), 2);
    assert_eq!(
        change.added,
        vec![
            REORDERING_WINDOW_SIZE as u64,
            REORDERING_WINDOW_SIZE as u64 + 1
        ]
    );
    assert_eq!(change.removed, vec![0]);
    assert_eq!(window.bitmap(), empty());
}

#[test]
fn slides_until_lowest_element_is_unseen_above_midpoint() {
    let mut window = ReorderingWindow::new(0, empty()).unwrap();
    window.set_seen(1).unwrap();
    let above_midpoint = (REORDERING_WINDOW_SIZE / 2) as u64;
    let change = window.set_seen(above_midpoint).unwrap();
    assert_eq!(window.base(), 2);
    assert_eq!(
        change.added,
        vec![
            REORDERING_WINDOW_SIZE as u64,
            REORDERING_WINDOW_SIZE as u64 + 1
        ]
    );
    assert_eq!(change.removed, vec![0, above_midpoint]);
    assert_eq!(window.bitmap()[1], 0x02);
}

#[test]
fn unseen_lists_the_window_gaps() {
    let mut window = ReorderingWindow::new(10, empty()).unwrap();
    window.set_seen(10).unwrap();
    window.set_seen(12).unwrap();
    let unseen = window.unseen();
    assert!(!unseen.contains(&10));
    assert!(unseen.contains(&11));
    assert!(!unseen.contains(&12));
    assert!(unseen.contains(&13));
}

#[test]
fn rejects_indices_outside_window() {
    let mut window = ReorderingWindow::new(10, empty()).unwrap();
    assert!(matches!(window.set_seen(9), Err(Error::WindowIndex)));
    assert!(matches!(
        window.set_seen(10 + REORDERING_WINDOW_SIZE as u64),
        Err(Error::WindowIndex)
    ));
}

#[test]
fn rejects_already_seen_indices() {
    let mut window = ReorderingWindow::new(0, empty()).unwrap();
    window.set_seen(5).unwrap();
    assert!(matches!(window.set_seen(5), Err(Error::WindowAlreadySeen)));
}

#[test]
fn rejects_invalid_base() {
    assert!(ReorderingWindow::new(u32::MAX as u64 + 2, empty()).is_err());
    assert!(ReorderingWindow::new(u32::MAX as u64 + 1, empty()).is_ok());
}

#[test]
fn builds_window_from_bitmap() {
    let mut bitmap = empty();
    bitmap[0] = 0x80; // index 0
    bitmap[3] = 0x01; // index 31
    let mut window = ReorderingWindow::new(7, bitmap).unwrap();
    assert_eq!(window.base(), 7);
    assert_eq!(window.bitmap(), bitmap);
    // Index 0 is already seen, 1 is not.
    assert!(matches!(window.set_seen(7), Err(Error::WindowAlreadySeen)));
    window.set_seen(8).unwrap();
}
