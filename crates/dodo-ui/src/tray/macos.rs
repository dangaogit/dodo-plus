//! AppKit objects are created, referenced and released exclusively on the main queue.
use super::{Events, MenuRow, TrayAction, TraySnapshot};
use dispatch2::DispatchQueue;
use objc2::{
    AnyThread, DefinedClass, MainThreadOnly, class, define_class, msg_send,
    rc::Retained,
    runtime::{AnyObject, ProtocolObject},
    sel,
};
use objc2_app_kit::{
    NSApplication, NSImage, NSMenu, NSMenuDelegate, NSMenuItem, NSSquareStatusItemLength,
    NSStatusBar, NSStatusItem, NSWindow,
};
use objc2_foundation::{MainThreadMarker, NSData, NSObject, NSObjectProtocol, NSSize, NSString};
use std::cell::{Cell, RefCell};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

const CORE_EVENT_CLASS: u32 = u32::from_be_bytes(*b"aevt");
const REOPEN_APPLICATION: u32 = u32::from_be_bytes(*b"rapp");

// The typed NSAppleEventManager bindings require additional Foundation features.
fn apple_events(_: MainThreadMarker) -> Retained<AnyObject> {
    // SAFETY: Foundation returns its shared NSAppleEventManager at +0.
    unsafe { msg_send![class!(NSAppleEventManager), sharedAppleEventManager] }
}

struct Actions {
    events: Events,
    snapshot: Cell<TraySnapshot>,
    presented: Cell<TraySnapshot>,
}

define_class!(
    // SAFETY: NSObject supports subclassing. AppKit and the target stay on the main thread.
    #[unsafe(super = NSObject)]
    #[thread_kind = MainThreadOnly]
    #[ivars = Actions]
    struct DodoTrayTarget;

    unsafe impl NSObjectProtocol for DodoTrayTarget {}

    unsafe impl NSMenuDelegate for DodoTrayTarget {
        #[unsafe(method(menuNeedsUpdate:))]
        fn prepare_menu(&self, menu: &NSMenu) {
            // Freeze labels and actions together while AppKit tracks the menu.
            let snapshot = self.ivars().snapshot.get();
            self.ivars().presented.set(snapshot);
            for (entry, row) in menu.itemArray().iter().zip(snapshot.menu()) {
                match row {
                    MenuRow::Separator => {}
                    MenuRow::Status(title) => entry.setTitle(&NSString::from_str(&title)),
                    MenuRow::Item(title, _, checked, enabled) => {
                        entry.setTitle(&NSString::from_str(title));
                        entry.setState(checked as isize);
                        entry.setEnabled(enabled);
                    }
                }
            }
        }
    }

    impl DodoTrayTarget {
        #[unsafe(method(dodoReopen:withReplyEvent:))]
        fn reopen(&self, _: &AnyObject, _: Option<&AnyObject>) {
            self.ivars().events.send(TrayAction::ShowWindow);
        }

        #[unsafe(method(dodoMenuAction:))]
        fn selected(&self, sender: &NSMenuItem) {
            let actions = self.ivars();
            if let Some(MenuRow::Item(_, action, _, true)) =
                actions.presented.get().menu().get(sender.tag() as usize)
            {
                actions.events.send(*action);
            }
        }

        #[unsafe(method(dodoQuit:))]
        fn quit(&self, _: &NSMenuItem) {
            self.ivars().events.send(TrayAction::Quit);
        }
    }
);

struct Status {
    item: Retained<NSStatusItem>,
    window: Retained<NSWindow>,
    target: Retained<DodoTrayTarget>,
}

thread_local! {
    static STATUS: RefCell<Option<Status>> = const { RefCell::new(None) };
}

impl Status {
    fn install(mtm: MainThreadMarker, snapshot: TraySnapshot, events: Events) -> Option<Self> {
        let app = NSApplication::sharedApplication(mtm);
        let window = app
            .windows()
            .iter()
            .find(|w| w.title().to_string() == "Dodo Plus")?;
        let image =
            NSImage::initWithData(NSImage::alloc(), &NSData::with_bytes(crate::brand::PNG))?;
        image.setSize(NSSize::new(18., 18.));
        let bar = NSStatusBar::systemStatusBar();
        let item = bar.statusItemWithLength(NSSquareStatusItemLength);
        let Some(button) = item.button(mtm) else {
            bar.removeStatusItem(&item);
            return None;
        };
        button.setImage(Some(&image));
        let target = DodoTrayTarget::alloc(mtm).set_ivars(Actions {
            events,
            snapshot: Cell::new(snapshot),
            presented: Cell::new(snapshot),
        });
        // SAFETY: Initialize a fresh NSObject subclass after setting its ivars.
        let target: Retained<DodoTrayTarget> = unsafe { msg_send![super(target), init] };

        // AppKit consumes Cmd+Q before Key dispatch. oxiview's default quitFramework:
        // emits the same CloseRequested as the red button, so route that item explicitly.
        if let Some(menu) = app
            .mainMenu()
            .and_then(|bar| bar.itemAtIndex(0))
            .and_then(|i| i.submenu())
        {
            for entry in menu.itemArray().iter() {
                if entry.action() == Some(sel!(quitFramework:)) {
                    // SAFETY: Status retains the matching target for the platform run.
                    unsafe {
                        entry.setTarget(Some(&target));
                        entry.setAction(Some(sel!(dodoQuit:)));
                    }
                }
            }
        }
        let menu = NSMenu::new(mtm);
        menu.setAutoenablesItems(false);
        for (index, row) in snapshot.menu().into_iter().enumerate() {
            let entry = match row {
                MenuRow::Separator => NSMenuItem::separatorItem(mtm),
                MenuRow::Status(_) => {
                    let entry = NSMenuItem::new(mtm);
                    entry.setEnabled(false);
                    entry
                }
                MenuRow::Item(..) => {
                    let entry = NSMenuItem::new(mtm);
                    entry.setTag(index as isize);
                    // SAFETY: The retained target implements dodoMenuAction: with this signature.
                    unsafe {
                        entry.setTarget(Some(&target));
                        entry.setAction(Some(sel!(dodoMenuAction:)));
                    }
                    entry
                }
            };
            menu.addItem(&entry);
        }
        menu.setDelegate(Some(ProtocolObject::from_ref(&*target)));
        target.menuNeedsUpdate(&menu);
        item.setMenu(Some(&menu));

        // SAFETY: Status retains the two-argument handler until remove() unregisters
        // it on the main queue. Leave oxiview's NSApplication delegate in place.
        unsafe {
            let _: () = msg_send![&*apple_events(mtm),
                setEventHandler: &*target,
                andSelector: sel!(dodoReopen:withReplyEvent:),
                forEventClass: CORE_EVENT_CLASS,
                andEventID: REOPEN_APPLICATION
            ];
        }
        let status = Self {
            item,
            window,
            target,
        };
        status.update(snapshot);
        Some(status)
    }

    fn update(&self, snapshot: TraySnapshot) {
        let mtm = self.target.mtm();
        self.target.ivars().snapshot.set(snapshot);
        if let Some(button) = self.item.button(mtm) {
            button.setToolTip(Some(&NSString::from_str(&snapshot.tooltip())));
        }
    }
}

fn on_main(f: impl FnOnce(&Status) + Send + 'static) {
    DispatchQueue::main().exec_async(move || {
        STATUS.with_borrow(|slot| {
            if let Some(status) = slot {
                f(status);
            }
        });
    });
}

pub(super) struct Tray(Arc<AtomicBool>);

impl Tray {
    pub fn new(snapshot: TraySnapshot, events: Events) -> Option<Self> {
        let ready = Arc::new(AtomicBool::new(false));
        let installed = ready.clone();
        DispatchQueue::main().exec_async(move || {
            if let Some(mtm) = MainThreadMarker::new()
                && let Some(status) = Status::install(mtm, snapshot, events)
            {
                STATUS.set(Some(status));
                installed.store(true, Ordering::Release);
            }
        });
        Some(Self(ready))
    }

    pub fn update(&self, snapshot: TraySnapshot) {
        on_main(move |status| status.update(snapshot));
    }

    pub fn hide(&self) -> bool {
        if !self.0.load(Ordering::Acquire) {
            return false;
        }
        on_main(|s| s.window.orderOut(None));
        true
    }

    pub fn show(&self) {
        on_main(|s| {
            let app = NSApplication::sharedApplication(s.target.mtm());
            if app.isHidden() {
                app.unhide(None);
            }
            if s.window.isMiniaturized() {
                s.window.deminiaturize(None);
            }
            // Also support macOS versions predating -activate.
            #[allow(deprecated)]
            app.activateIgnoringOtherApps(true);
            s.window.makeKeyAndOrderFront(None);
            if !app.isActive() {
                s.window.orderFrontRegardless();
            }
        });
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        DispatchQueue::main().exec_async(remove);
    }
}

// Also called directly after run_hosted in case its main loop has already stopped.
pub(crate) fn remove() {
    if let Some(status) = STATUS.take() {
        // SAFETY: Remove the same event pair before releasing the target.
        unsafe {
            let _: () = msg_send![&*apple_events(status.target.mtm()),
                removeEventHandlerForEventClass: CORE_EVENT_CLASS,
                andEventID: REOPEN_APPLICATION
            ];
        }
        NSStatusBar::systemStatusBar().removeStatusItem(&status.item);
    }
}
