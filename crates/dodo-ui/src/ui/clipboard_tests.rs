//! Headless checks that Dodo Plus text inputs use the `oxiview` editor
//! clipboard (Cmd/Ctrl+C/X/V) and that host-owned clipboard replies still
//! reach `DodoHost`.

use super::settings_screen::password_input;
use super::typeface;
use oxiview::base::Size;
use oxiview::desktop::{
    ClipboardRequest, ClipboardResponse, KeyCode, LogicalKey, PlatformCommand, RequestId,
    ShortcutPlatform, WindowEvent,
};
use oxiview::style::linear::TypeRole;
use oxiview::{NodeId, Signal, TextArea, TextField, UiTree, signal};
use std::time::Duration;

const VIEWPORT: Size = Size::new(640.0, 480.0);

fn press(tree: &mut UiTree, code: KeyCode, letter: &str, at_ms: u64) -> bool {
    let modifiers = ShortcutPlatform::current().primary_modifier();
    let mut handled = false;
    for (pressed, offset) in [(true, 0), (false, 5)] {
        let result = tree
            .dispatch(
                &WindowEvent::Key {
                    code,
                    logical: LogicalKey::Character(letter.into()),
                    modifiers,
                    pressed,
                    repeat: false,
                    timestamp: Duration::from_millis(at_ms + offset),
                },
                VIEWPORT,
                |_, _, _| {},
            )
            .unwrap();
        handled |= pressed && result.key_handled;
    }
    handled
}

fn drain(tree: &mut UiTree) -> Vec<ClipboardRequest> {
    let mut commands = Vec::new();
    tree.drain_text_clipboard_commands(&mut commands);
    commands
        .into_iter()
        .filter_map(|command| match command {
            PlatformCommand::Clipboard(request) => Some(request),
            _ => None,
        })
        .collect()
}

fn reply(tree: &mut UiTree, id: RequestId, result: Result<ClipboardResponse, String>) -> bool {
    tree.dispatch(
        &WindowEvent::Clipboard { id, result },
        VIEWPORT,
        |_, _, _| {},
    )
    .unwrap()
    .clipboard_handled
}

fn paste(tree: &mut UiTree, text: &str, at_ms: u64) {
    assert!(press(tree, KeyCode::KeyV, "v", at_ms));
    let requests = drain(tree);
    let [ClipboardRequest::Read { id }] = requests.as_slice() else {
        panic!("expected one clipboard read, got {requests:?}");
    };
    assert!(reply(
        tree,
        *id,
        Ok(ClipboardResponse::Read(Some(text.into())))
    ));
}

fn mount_field(tree: &mut UiTree, field: &TextField, name: &str, value: Signal<String>) -> NodeId {
    let view = field.bound_view(name, typeface(TypeRole::CodeSm), value);
    tree.mount(tree.root(), view).unwrap();
    let id = field.node().expect("mounted text field");
    tree.focus(id).unwrap();
    id
}

#[test]
fn text_field_copy_cut_paste_updates_bound_signal() {
    let mut tree = UiTree::new().unwrap();
    let value = signal(String::new()).unwrap();
    let field = TextField::new("");
    mount_field(&mut tree, &field, "Username", value);

    paste(&mut tree, "alice", 10);
    assert_eq!(value.get().unwrap(), "alice");

    assert!(press(&mut tree, KeyCode::KeyA, "a", 30));
    assert!(press(&mut tree, KeyCode::KeyC, "c", 40));
    let copied = drain(&mut tree);
    assert!(matches!(
        copied.as_slice(),
        [ClipboardRequest::Write { text, .. }] if text == "alice"
    ));
    assert!(reply(
        &mut tree,
        copied[0].id(),
        Ok(ClipboardResponse::Written)
    ));
    assert_eq!(value.get().unwrap(), "alice");

    assert!(press(&mut tree, KeyCode::KeyX, "x", 60));
    let cut = drain(&mut tree);
    assert_eq!(cut.len(), 1);
    assert!(reply(
        &mut tree,
        cut[0].id(),
        Ok(ClipboardResponse::Written)
    ));
    assert_eq!(value.get().unwrap(), "");
}

#[test]
fn profile_yaml_text_area_paste_keeps_line_breaks() {
    let mut tree = UiTree::new().unwrap();
    let value = signal(String::new()).unwrap();
    let editor = TextArea::new("");
    let view = editor.bound_view("Profile YAML", typeface(TypeRole::CodeMd), value);
    tree.mount(tree.root(), view).unwrap();
    tree.focus(editor.node().expect("mounted text area"))
        .unwrap();

    let yaml = "kind: client\nremote: host:4433\n";
    paste(&mut tree, yaml, 10);
    assert_eq!(value.get().unwrap(), yaml);
}

#[test]
fn password_input_allows_paste_but_blocks_copy_and_cut() {
    let mut tree = UiTree::new().unwrap();
    let value = signal(String::new()).unwrap();
    let field = password_input();
    assert!(field.is_secure());
    mount_field(&mut tree, &field, "Password", value);

    paste(&mut tree, "s3cret", 10);
    assert_eq!(value.get().unwrap(), "s3cret");

    assert!(press(&mut tree, KeyCode::KeyA, "a", 30));
    press(&mut tree, KeyCode::KeyC, "c", 40);
    press(&mut tree, KeyCode::KeyX, "x", 50);
    assert!(
        drain(&mut tree).is_empty(),
        "secure field must not write the clipboard"
    );
    assert_eq!(value.get().unwrap(), "s3cret");
}

#[test]
fn host_owned_clipboard_reply_is_left_for_dodo_host() {
    let mut tree = UiTree::new().unwrap();
    // DodoHost allocates request ids upward from 1 for "Copy" buttons.
    assert!(!reply(
        &mut tree,
        RequestId(1),
        Ok(ClipboardResponse::Written)
    ));
}
