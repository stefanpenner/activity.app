pub mod actions;
pub mod bottom_panel;
pub mod controller;
#[cfg(feature = "ui-fuzzer")]
pub mod fuzzer;
pub mod graphs;
pub mod inspector_window;
pub mod menubar;
pub mod monitors;
pub mod prefs;
pub mod process_table;
pub mod table_policy;
pub mod updater;
pub mod viewer_theme;

/// Configures a small fixed-size opaque/non-HDR `NSView` layer to use an 8-bit `RGBA8`
/// (`kCAContentsFormatRGBA8Uint`) backing store and `OnSetNeedsDisplay` redraw policy
/// instead of macOS's default 16-bit half-float (`RGBA16Float`) HDR surface, halving
/// IOSurface GPU memory and compositing bandwidth with zero visual difference.
///
/// NOTE: Do NOT call this on large scrollable document views (`NSOutlineView`) — forcing
/// `wantsLayer = true` on a 19,000pt tall table triggers tiled CALayer allocations.
pub fn optimize_non_hdr_layer(view: &objc2_app_kit::NSView) {
    view.setWantsLayer(true);
    // NSViewLayerContentsRedrawOnSetNeedsDisplay = 2
    unsafe {
        let _: () = objc2::msg_send![view, setLayerContentsRedrawPolicy: 2isize];
        let layer: *mut objc2::runtime::AnyObject = objc2::msg_send![view, layer];
        if !layer.is_null() {
            let fmt = objc2_foundation::NSString::from_str("RGBA8");
            let _: () = objc2::msg_send![layer, setContentsFormat: &*fmt];
        }
    }
}
